using System.Security.Cryptography;
using System.Text.Json;
using Vault.Core;
using Vault.Core.Ipc;

namespace Vault.Ipc;

public interface IFrameTransport
{
    /// <summary>Next frame, or null when the peer closed the connection.</summary>
    Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken);

    Task SendAsync(byte[] frame, CancellationToken cancellationToken);
}

public sealed class StreamFrameTransport(Stream stream) : IFrameTransport
{
    public Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken) => Framing.ReadAsync(stream, cancellationToken);

    public Task SendAsync(byte[] frame, CancellationToken cancellationToken) => Framing.WriteAsync(stream, frame, cancellationToken);
}

/// <summary>Allows one pending pairing at a time and at most one new pairing every 10 seconds.</summary>
public sealed class PairingGate(TimeProvider time)
{
    public static readonly TimeSpan Cooldown = TimeSpan.FromSeconds(10);
    private readonly Lock _gate = new();
    private bool _pending;
    private DateTimeOffset _last = DateTimeOffset.MinValue;

    public bool TryBegin()
    {
        lock (_gate)
        {
            var now = time.GetUtcNow();
            if (_pending || now - _last < Cooldown)
            {
                return false;
            }

            _pending = true;
            _last = now;
            return true;
        }
    }

    public void End()
    {
        lock (_gate)
        {
            _pending = false;
        }
    }
}

/// <summary>
/// App side of one connection (IPC_PROTOCOL §4–6): either a pairing exchange or a session.
/// Any protocol violation ends the connection; nothing about the vault is sent before a valid
/// session exists.
/// </summary>
public sealed class IpcConnection(
    IFrameTransport transport,
    IIpcVaultBackend backend,
    IPairingStore pairings,
    IPairingApprover approver,
    PairingGate gate)
{
    public static readonly TimeSpan PairingTimeout = TimeSpan.FromMinutes(2);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            var first = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (first is null)
            {
                return;
            }

            using var doc = Json.Parse(first);
            var root = doc.RootElement;
            switch (Json.RequiredString(root, "t", 32))
            {
                case "pair_init":
                    await PairAsync(root, cancellationToken).ConfigureAwait(false);
                    break;
                case "hello":
                    await SessionAsync(root, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    await SendErrorAsync("bad_request", cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (IpcProtocolException)
        {
            await TrySendErrorAsync("bad_request", cancellationToken).ConfigureAwait(false);
        }
        catch (VaultAuthenticationException)
        {
            // Bad key, bad sequence number or tampered message: close without detail.
        }
        catch (IOException)
        {
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task PairAsync(JsonElement root, CancellationToken cancellationToken)
    {
        if (!gate.TryBegin())
        {
            await SendErrorAsync("busy", cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            var extensionPublic = Json.Base64(root, "ext_pub", IpcCrypto.PublicKeySize);
            var extensionNonce = Json.Base64(root, "ext_nonce", IpcCrypto.NonceSize);
            using var keyPair = new PairingKeyPair();
            var appNonce = IpcCrypto.NewNonce();
            var pairingId = IpcCrypto.NewPairingId();
            using var result = IpcCrypto.DerivePairing(keyPair, extensionPublic, extensionPublic, keyPair.PublicKey, extensionNonce, appNonce, pairingId);

            await SendAsync(w =>
            {
                w.WriteString("t", "pair_offer");
                w.WriteBase64String("pairing_id", pairingId);
                w.WriteBase64String("app_pub", keyPair.PublicKey);
                w.WriteBase64String("app_nonce", appNonce);
            }, cancellationToken).ConfigureAwait(false);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(PairingTimeout);
            var approval = approver.ApproveAsync(result.Code, timeout.Token);
            var confirmation = transport.ReceiveAsync(timeout.Token);

            if (await Task.WhenAny(approval, confirmation).ConfigureAwait(false) == confirmation
                && (confirmation.IsFaulted || confirmation.IsCanceled || confirmation.Result is null))
            {
                await timeout.CancelAsync().ConfigureAwait(false); // extension went away: dismiss the prompt
                return;
            }

            if (!await approval.ConfigureAwait(false))
            {
                await SendErrorAsync("rejected", cancellationToken).ConfigureAwait(false);
                return;
            }

            var confirmFrame = await confirmation.ConfigureAwait(false) ?? throw new IpcProtocolException("Connection closed.");
            using var confirm = Json.Parse(confirmFrame);
            var c = confirm.RootElement;
            if (Json.RequiredString(c, "t", 32) != "pair_confirm"
                || !CryptographicOperations.FixedTimeEquals(Json.Base64(c, "pairing_id", IpcCrypto.PairingIdSize), pairingId)
                || !IpcCrypto.VerifyPairProof(result.PairingKey, fromExtension: true, Json.Base64(c, "proof", 32)))
            {
                await SendErrorAsync("rejected", cancellationToken).ConfigureAwait(false);
                return;
            }

            pairings.Save(pairingId, result.PairingKey);
            var appProof = IpcCrypto.PairProof(result.PairingKey, fromExtension: false);
            await SendAsync(w =>
            {
                w.WriteString("t", "pair_done");
                w.WriteBase64String("pairing_id", pairingId);
                w.WriteBase64String("proof", appProof);
            }, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.End();
        }
    }

    private async Task SessionAsync(JsonElement root, CancellationToken cancellationToken)
    {
        var pairingId = Json.Base64(root, "pairing_id", IpcCrypto.PairingIdSize);
        var extensionNonce = Json.Base64(root, "nonce", IpcCrypto.NonceSize);
        using var pairingKey = pairings.Load(pairingId);
        if (pairingKey is null)
        {
            await SendErrorAsync("unknown_pairing", cancellationToken).ConfigureAwait(false);
            return;
        }

        var appNonce = IpcCrypto.NewNonce();
        await SendAsync(w =>
        {
            w.WriteString("t", "hello_ok");
            w.WriteBase64String("nonce", appNonce);
        }, cancellationToken).ConfigureAwait(false);

        using var channel = IpcCrypto.OpenSession(pairingKey, pairingId, extensionNonce, appNonce, isApp: true);
        var dispatcher = new RequestDispatcher(backend);
        while (await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false) is { } frame)
        {
            ulong seq;
            byte[] ciphertext;
            using (var doc = Json.Parse(frame))
            {
                var m = doc.RootElement;
                if (Json.RequiredString(m, "t", 32) != "msg")
                {
                    throw new IpcProtocolException("Expected an encrypted message.");
                }

                seq = Json.UInt64(m, "seq");
                ciphertext = Json.Base64Any(m, "ct", SecureChannel.MaxPlaintext + SecureChannel.TagSize);
            }

            using var request = channel.Open(seq, ciphertext);
            using var response = await dispatcher.HandleAsync(request).ConfigureAwait(false);
            var (outSeq, sealedResponse) = channel.Seal(response.ReadOnlySpan);
            await SendAsync(w =>
            {
                w.WriteString("t", "msg");
                w.WriteNumber("seq", outSeq);
                w.WriteBase64String("ct", sealedResponse);
            }, cancellationToken).ConfigureAwait(false);
        }
    }

    private Task SendAsync(Action<Utf8JsonWriter> body, CancellationToken cancellationToken) =>
        transport.SendAsync(Json.WritePlain(body), cancellationToken);

    private Task SendErrorAsync(string code, CancellationToken cancellationToken) =>
        SendAsync(w =>
        {
            w.WriteString("t", "error");
            w.WriteString("error", code);
        }, cancellationToken);

    private async Task TrySendErrorAsync(string code, CancellationToken cancellationToken)
    {
        try
        {
            await SendErrorAsync(code, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException)
        {
        }
        catch (IpcProtocolException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }
}
