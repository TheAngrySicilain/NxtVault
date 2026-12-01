using System.Buffers.Binary;
using System.Security.Cryptography;
using NSec.Cryptography;
using Vault.Core.Crypto;
using Vault.Core.Generation;

namespace Vault.Core.Ipc;

/// <summary>An ephemeral X25519 key pair for one pairing attempt. Dispose as soon as the pairing ends.</summary>
public sealed class PairingKeyPair : IDisposable
{
    private readonly Key _private;

    public PairingKeyPair()
    {
        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None };
        _private = Key.Create(KeyAgreementAlgorithm.X25519, in parameters);
        PublicKey = _private.PublicKey.Export(KeyBlobFormat.RawPublicKey);
    }

    /// <summary>Tests only: a fixed private key, for cross-implementation test vectors.</summary>
    internal PairingKeyPair(ReadOnlySpan<byte> rawPrivateKey)
    {
        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None };
        _private = Key.Import(KeyAgreementAlgorithm.X25519, rawPrivateKey, KeyBlobFormat.RawPrivateKey, in parameters);
        PublicKey = _private.PublicKey.Export(KeyBlobFormat.RawPublicKey);
    }

    public byte[] PublicKey { get; }

    internal Key PrivateKey => _private;

    public void Dispose() => _private.Dispose();
}

/// <summary>Result of a pairing key agreement: the long-term pairing key and the 6-word comparison code.</summary>
public sealed class PairingResult : IDisposable
{
    internal PairingResult(SecretBuffer pairingKey, IReadOnlyList<string> codeWords)
    {
        PairingKey = pairingKey;
        CodeWords = codeWords;
    }

    public SecretBuffer PairingKey { get; }

    /// <summary>Six EFF wordlist words both sides display for the user to compare.</summary>
    public IReadOnlyList<string> CodeWords { get; }

    public string Code => string.Join(' ', CodeWords);

    public void Dispose() => PairingKey.Dispose();
}

/// <summary>
/// IPC cryptography (CRYPTO_SPEC §12, IPC_PROTOCOL §3–5): X25519 pairing with a user-compared code,
/// HKDF-SHA256 key derivation, AES-256-GCM sessions with strict sequence numbers.
/// </summary>
public static class IpcCrypto
{
    public const int PublicKeySize = 32;
    public const int NonceSize = 16;
    public const int PairingIdSize = 16;
    public const int CodeWordCount = 6;

    public static byte[] NewNonce() => RandomNumberGenerator.GetBytes(NonceSize);

    public static byte[] NewPairingId() => RandomNumberGenerator.GetBytes(PairingIdSize);

    /// <exception cref="VaultAuthenticationException">Invalid peer key or a degenerate shared secret.</exception>
    public static PairingResult DerivePairing(
        PairingKeyPair own,
        ReadOnlySpan<byte> peerPublicKey,
        ReadOnlySpan<byte> extensionPublicKey,
        ReadOnlySpan<byte> appPublicKey,
        ReadOnlySpan<byte> extensionNonce,
        ReadOnlySpan<byte> appNonce,
        ReadOnlySpan<byte> pairingId)
    {
        ArgumentNullException.ThrowIfNull(own);
        RequireLength(peerPublicKey, PublicKeySize);
        RequireLength(extensionPublicKey, PublicKeySize);
        RequireLength(appPublicKey, PublicKeySize);
        RequireLength(extensionNonce, NonceSize);
        RequireLength(appNonce, NonceSize);
        RequireLength(pairingId, PairingIdSize);

        if (!NSec.Cryptography.PublicKey.TryImport(KeyAgreementAlgorithm.X25519, peerPublicKey, KeyBlobFormat.RawPublicKey, out var peer) || peer is null)
        {
            throw new VaultAuthenticationException();
        }

        var transcript = Transcript(extensionPublicKey, appPublicKey, extensionNonce, appNonce, pairingId);
        var parameters = new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.None };
        using var shared = KeyAgreementAlgorithm.X25519.Agree(own.PrivateKey, peer, in parameters)
            ?? throw new VaultAuthenticationException(); // libsodium rejects low-order points

        var pairingKey = new SecretBuffer(32);
        KeyDerivationAlgorithm.HkdfSha256.DeriveBytes(shared, transcript, ByteWriter.EncodeLabel("ipc/pair-key"), pairingKey.Span);

        Span<byte> codeBytes = stackalloc byte[CodeWordCount * 4];
        KeyDerivationAlgorithm.HkdfSha256.DeriveBytes(shared, transcript, ByteWriter.EncodeLabel("ipc/pair-code"), codeBytes);
        var words = Wordlist.Words;
        var code = new string[CodeWordCount];
        for (var i = 0; i < CodeWordCount; i++)
        {
            code[i] = words[(int)(BinaryPrimitives.ReadUInt32BigEndian(codeBytes[(i * 4)..]) % (uint)words.Count)];
        }

        return new PairingResult(pairingKey, code);
    }

    /// <summary>Key-confirmation proof after both users confirmed the code.</summary>
    public static byte[] PairProof(SecretBuffer pairingKey, bool fromExtension)
    {
        ArgumentNullException.ThrowIfNull(pairingKey);
        return HMACSHA256.HashData(pairingKey.ReadOnlySpan, ByteWriter.EncodeLabel(fromExtension ? "ipc/pair-proof-ext" : "ipc/pair-proof-app"));
    }

    public static bool VerifyPairProof(SecretBuffer pairingKey, bool fromExtension, ReadOnlySpan<byte> proof) =>
        CryptographicOperations.FixedTimeEquals(PairProof(pairingKey, fromExtension), proof);

    /// <summary>Derives the two directional session keys and returns this side's channel.</summary>
    public static SecureChannel OpenSession(SecretBuffer pairingKey, ReadOnlySpan<byte> pairingId, ReadOnlySpan<byte> extensionNonce, ReadOnlySpan<byte> appNonce, bool isApp)
    {
        ArgumentNullException.ThrowIfNull(pairingKey);
        RequireLength(pairingId, PairingIdSize);
        RequireLength(extensionNonce, NonceSize);
        RequireLength(appNonce, NonceSize);
        if (pairingKey.Length != 32)
        {
            throw new ArgumentException("Pairing key has the wrong length.", nameof(pairingKey));
        }

        Span<byte> salt = stackalloc byte[NonceSize * 2];
        extensionNonce.CopyTo(salt);
        appNonce.CopyTo(salt[NonceSize..]);
        var e2a = new SecretBuffer(32);
        var a2e = new SecretBuffer(32);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, pairingKey.ReadOnlySpan, e2a.Span, salt, ByteWriter.EncodeLabel("ipc/e2a"));
        HKDF.DeriveKey(HashAlgorithmName.SHA256, pairingKey.ReadOnlySpan, a2e.Span, salt, ByteWriter.EncodeLabel("ipc/a2e"));
        return new SecureChannel(pairingId.ToArray(), isApp ? a2e : e2a, isApp ? e2a : a2e, isApp);
    }

    internal static byte[] Transcript(ReadOnlySpan<byte> extensionPublicKey, ReadOnlySpan<byte> appPublicKey, ReadOnlySpan<byte> extensionNonce, ReadOnlySpan<byte> appNonce, ReadOnlySpan<byte> pairingId) =>
        SHA256.HashData(new ByteWriter().Label("ipc/pair").Bytes(extensionPublicKey).Bytes(appPublicKey).Bytes(extensionNonce).Bytes(appNonce).Bytes(pairingId).ToArray());

    private static void RequireLength(ReadOnlySpan<byte> value, int length)
    {
        if (value.Length != length)
        {
            throw new VaultAuthenticationException();
        }
    }
}

/// <summary>
/// One direction-keyed AES-256-GCM session. Sequence numbers start at 1 and must increase by
/// exactly one; any violation or authentication failure poisons the channel (replay protection).
/// </summary>
public sealed class SecureChannel : IDisposable
{
    public const byte DirectionExtensionToApp = 1;
    public const byte DirectionAppToExtension = 2;
    public const int TagSize = 16;
    public const int MaxPlaintext = 64 * 1024;

    private readonly byte[] _pairingId;
    private readonly AesGcm _send;
    private readonly AesGcm _receive;
    private readonly byte _sendDirection;
    private readonly byte _receiveDirection;
    private ulong _sentSeq;
    private ulong _receivedSeq;
    private bool _poisoned;

    internal SecureChannel(byte[] pairingId, SecretBuffer sendKey, SecretBuffer receiveKey, bool isApp)
    {
        _pairingId = pairingId;
        try
        {
            _send = new AesGcm(sendKey.ReadOnlySpan, TagSize);
            _receive = new AesGcm(receiveKey.ReadOnlySpan, TagSize);
        }
        finally
        {
            sendKey.Dispose();
            receiveKey.Dispose();
        }

        _sendDirection = isApp ? DirectionAppToExtension : DirectionExtensionToApp;
        _receiveDirection = isApp ? DirectionExtensionToApp : DirectionAppToExtension;
    }

    public bool IsPoisoned => _poisoned;

    public (ulong Seq, byte[] Ciphertext) Seal(ReadOnlySpan<byte> plaintext)
    {
        if (_poisoned)
        {
            throw new InvalidOperationException("The secure channel is closed.");
        }

        if (plaintext.Length > MaxPlaintext)
        {
            throw new ArgumentException("Message too large.", nameof(plaintext));
        }

        var seq = checked(++_sentSeq);
        var output = new byte[plaintext.Length + TagSize];
        _send.Encrypt(Nonce(seq), plaintext, output.AsSpan(0, plaintext.Length), output.AsSpan(plaintext.Length), AssociatedData(_sendDirection, seq));
        return (seq, output);
    }

    /// <exception cref="VaultAuthenticationException">Wrong sequence number or failed authentication; the channel is closed.</exception>
    public SecretBuffer Open(ulong seq, ReadOnlySpan<byte> ciphertext)
    {
        if (_poisoned || seq != _receivedSeq + 1 || ciphertext.Length < TagSize || ciphertext.Length - TagSize > MaxPlaintext)
        {
            _poisoned = true;
            throw new VaultAuthenticationException();
        }

        var plaintext = new SecretBuffer(ciphertext.Length - TagSize);
        try
        {
            _receive.Decrypt(Nonce(seq), ciphertext[..^TagSize], ciphertext[^TagSize..], plaintext.Span, AssociatedData(_receiveDirection, seq));
        }
        catch (AuthenticationTagMismatchException)
        {
            plaintext.Dispose();
            _poisoned = true;
            throw new VaultAuthenticationException();
        }

        _receivedSeq = seq;
        return plaintext;
    }

    public void Dispose()
    {
        _poisoned = true;
        _send.Dispose();
        _receive.Dispose();
    }

    private static byte[] Nonce(ulong seq)
    {
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), seq);
        return nonce;
    }

    private byte[] AssociatedData(byte direction, ulong seq)
    {
        var writer = new ByteWriter().Label("ipc/msg").Bytes(_pairingId).U8(direction);
        Span<byte> seqBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(seqBytes, seq);
        return writer.Bytes(seqBytes).ToArray();
    }
}
