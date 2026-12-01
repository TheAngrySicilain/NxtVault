using System.Buffers.Binary;
using System.Text;

namespace Vault.Core.Crypto;

/// <summary>
/// Builds the canonical non-secret byte strings used as AEAD associated data and HKDF info
/// (CRYPTO_SPEC §3). Fixed-width little-endian integers, big-endian UUIDs, length-prefixed labels.
/// </summary>
internal sealed class ByteWriter
{
    public const string LabelPrefix = "NxtVault/v1/";

    private readonly List<byte> _bytes = new(96);

    /// <summary>Writes <c>u8 length || ASCII("NxtVault/v1/" + name)</c>.</summary>
    public ByteWriter Label(string name)
    {
        var text = LabelPrefix + name;
        if (text.Length > byte.MaxValue || !Ascii.IsValid(text))
        {
            throw new ArgumentException("Labels must be ASCII and at most 255 bytes.", nameof(name));
        }

        _bytes.Add((byte)text.Length);
        _bytes.AddRange(Encoding.ASCII.GetBytes(text));
        return this;
    }

    public ByteWriter Uuid(Guid id)
    {
        Span<byte> buffer = stackalloc byte[16];
        if (!id.TryWriteBytes(buffer, bigEndian: true, out _))
        {
            throw new InvalidOperationException("UUID encoding failed.");
        }

        return Bytes(buffer);
    }

    public ByteWriter U8(byte value)
    {
        _bytes.Add(value);
        return this;
    }

    public ByteWriter U16(ushort value)
    {
        Span<byte> buffer = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
        return Bytes(buffer);
    }

    public ByteWriter U32(uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
        return Bytes(buffer);
    }

    public ByteWriter I64(long value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, value);
        return Bytes(buffer);
    }

    public ByteWriter Bytes(ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            _bytes.Add(b);
        }

        return this;
    }

    public byte[] ToArray() => [.. _bytes];

    public static byte[] EncodeLabel(string name) => new ByteWriter().Label(name).ToArray();
}
