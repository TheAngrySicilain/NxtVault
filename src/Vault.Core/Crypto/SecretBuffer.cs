using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// Holds secret bytes (keys, passwords, decrypted payloads) in a pinned array so the GC never
/// copies them, and wipes them with <see cref="CryptographicOperations.ZeroMemory"/> on dispose.
/// Always use with <c>using</c>. Never convert the contents to <see cref="string"/>.
/// </summary>
public sealed class SecretBuffer : IDisposable
{
    private byte[]? _buffer;

    public SecretBuffer(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        _buffer = GC.AllocateArray<byte>(length, pinned: true);
    }

    ~SecretBuffer()
    {
        var buffer = _buffer;
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public int Length => Buffer.Length;

    public bool IsDisposed => Volatile.Read(ref _buffer) is null;

    /// <summary>Writable view. Do not hold on to it past the buffer's lifetime.</summary>
    public Span<byte> Span => Buffer;

    public ReadOnlySpan<byte> ReadOnlySpan => Buffer;

    /// <summary>The backing array, exposed only so tests can verify it is wiped.</summary>
    internal byte[] BackingArrayForTests => Buffer;

    private byte[] Buffer => Volatile.Read(ref _buffer) ?? throw new ObjectDisposedException(nameof(SecretBuffer));

    public static SecretBuffer CopyOf(ReadOnlySpan<byte> source)
    {
        var copy = new SecretBuffer(source.Length);
        source.CopyTo(copy.Span);
        return copy;
    }

    public static SecretBuffer Random(int length)
    {
        var buffer = new SecretBuffer(length);
        RandomNumberGenerator.Fill(buffer.Span);
        return buffer;
    }

    public void Dispose()
    {
        var buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        GC.SuppressFinalize(this);
    }

    /// <summary>Never reveals contents.</summary>
    public override string ToString() => "SecretBuffer(redacted)";
}
