using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Vault.Core.Crypto;
using Vault.Core.Ipc;
using Vault.Core.Model;

namespace Vault.Ipc.Tests;

/// <summary>Two connected in-memory frame transports.</summary>
internal sealed class MemoryLink
{
    private readonly Channel<byte[]?> _toServer = Channel.CreateUnbounded<byte[]?>();
    private readonly Channel<byte[]?> _toClient = Channel.CreateUnbounded<byte[]?>();

    public MemoryLink()
    {
        Server = new End(_toServer.Reader, _toClient.Writer);
        Client = new End(_toClient.Reader, _toServer.Writer);
    }

    public End Server { get; }

    public End Client { get; }

    internal sealed class End(ChannelReader<byte[]?> reader, ChannelWriter<byte[]?> writer) : IFrameTransport
    {
        public async Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await reader.ReadAsync(cancellationToken);
            }
            catch (ChannelClosedException)
            {
                return null;
            }
        }

        public async Task SendAsync(byte[] frame, CancellationToken cancellationToken) => await writer.WriteAsync(frame, cancellationToken);

        public void Close() => writer.TryComplete();
    }
}

internal sealed class FakeBackend : IIpcVaultBackend
{
    public bool Locked { get; set; }

    public List<VaultItem> Items { get; } = [];

    public Task<bool> IsLockedAsync() => Task.FromResult(Locked);

    public Task<IReadOnlyList<VaultItem>> WebLoginsAsync() => Task.FromResult<IReadOnlyList<VaultItem>>(Items.Where(i => i.Payload is WebLogin).ToList());

    public Task<VaultItem?> GetItemAsync(Guid id) => Task.FromResult(Items.FirstOrDefault(i => i.Id == id));

    public Task<Guid> SaveWebLoginAsync(WebLogin login)
    {
        var item = new VaultItem(Guid.NewGuid(), login);
        Items.Add(item);
        return Task.FromResult(item.Id);
    }

    public Task<string> GeneratePasswordAsync(int length) => Task.FromResult(new string('x', length));
}

internal sealed class MemoryPairings : IPairingStore
{
    public Dictionary<string, byte[]> Keys { get; } = [];

    public SecretBuffer? Load(ReadOnlySpan<byte> pairingId) => Keys.TryGetValue(Convert.ToBase64String(pairingId), out var k) ? SecretBuffer.CopyOf(k) : null;

    public void Save(ReadOnlySpan<byte> pairingId, SecretBuffer pairingKey) => Keys[Convert.ToBase64String(pairingId)] = pairingKey.ReadOnlySpan.ToArray();

    public void Delete(ReadOnlySpan<byte> pairingId) => Keys.Remove(Convert.ToBase64String(pairingId));

    public IReadOnlyList<PairingInfo> List() => [.. Keys.Keys.Select(k => new PairingInfo(k, DateTimeOffset.UnixEpoch))];
}

internal sealed class FakeApprover(bool answer) : IPairingApprover
{
    public string? ShownCode { get; private set; }

    public Task<bool> ApproveAsync(string code, CancellationToken cancellationToken)
    {
        ShownCode = code;
        return Task.FromResult(answer);
    }
}

/// <summary>Plays the extension's side of the protocol using the same Core crypto (as the TS extension must).</summary>
internal sealed class FakeExtension(IFrameTransport transport)
{
    public byte[]? PairingId { get; private set; }

    public SecretBuffer? PairingKey { get; private set; }

    public string? Code { get; private set; }

    public SecureChannel? Channel { get; private set; }

    public async Task<JsonElement> PairAsync(bool confirm = true, bool tamperProof = false)
    {
        using var keyPair = new PairingKeyPair();
        var nonce = IpcCrypto.NewNonce();
        await Send(new { t = "pair_init", ext_pub = keyPair.PublicKey, ext_nonce = nonce });
        var offer = await Receive();
        if (offer.GetProperty("t").GetString() != "pair_offer")
        {
            return offer;
        }

        PairingId = offer.GetProperty("pairing_id").GetBytesFromBase64();
        var appPub = offer.GetProperty("app_pub").GetBytesFromBase64();
        using var result = IpcCrypto.DerivePairing(keyPair, appPub, keyPair.PublicKey, appPub, nonce, offer.GetProperty("app_nonce").GetBytesFromBase64(), PairingId);
        Code = result.Code;
        PairingKey = SecretBuffer.CopyOf(result.PairingKey.ReadOnlySpan);
        if (!confirm)
        {
            return offer;
        }

        var proof = IpcCrypto.PairProof(result.PairingKey, fromExtension: true);
        if (tamperProof)
        {
            proof[0] ^= 1;
        }

        await Send(new { t = "pair_confirm", pairing_id = PairingId, proof });
        return await Receive();
    }

    public async Task<JsonElement> HelloAsync(byte[]? pairingId = null)
    {
        var nonce = IpcCrypto.NewNonce();
        await Send(new { t = "hello", pairing_id = pairingId ?? PairingId, nonce });
        var reply = await Receive();
        if (reply.GetProperty("t").GetString() == "hello_ok")
        {
            Channel = IpcCrypto.OpenSession(PairingKey!, pairingId ?? PairingId!, nonce, reply.GetProperty("nonce").GetBytesFromBase64(), isApp: false);
        }

        return reply;
    }

    /// <summary>Sends an encrypted request; returns the decrypted response, or null if the app closed the connection.</summary>
    public async Task<JsonElement?> RequestAsync(object request)
    {
        var (seq, ct) = Channel!.Seal(JsonSerializer.SerializeToUtf8Bytes(request));
        LastSentFrame = JsonSerializer.SerializeToUtf8Bytes(new { t = "msg", seq, ct });
        await transport.SendAsync(LastSentFrame, CancellationToken.None);
        return await ReceiveEncryptedAsync();
    }

    public byte[]? LastSentFrame { get; private set; }

    public async Task<JsonElement?> ReceiveEncryptedAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var frame = await transport.ReceiveAsync(timeout.Token);
        if (frame is null)
        {
            return null;
        }

        using var doc = JsonDocument.Parse(frame);
        using var plain = Channel!.Open(doc.RootElement.GetProperty("seq").GetUInt64(), doc.RootElement.GetProperty("ct").GetBytesFromBase64());
        return JsonDocument.Parse(plain.ReadOnlySpan.ToArray()).RootElement.Clone();
    }

    public Task SendRaw(byte[] frame) => transport.SendAsync(frame, CancellationToken.None);

    public Task Send(object message) => transport.SendAsync(JsonSerializer.SerializeToUtf8Bytes(message), CancellationToken.None);

    public async Task<JsonElement> Receive()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var frame = await transport.ReceiveAsync(timeout.Token) ?? throw new IOException("closed");
        return JsonDocument.Parse(frame).RootElement.Clone();
    }

    public async Task<bool> IsClosedAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return await transport.ReceiveAsync(timeout.Token) is null;
    }
}

internal static class Utf8
{
    public static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);
}
