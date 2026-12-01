using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Vault.Core.Crypto;

namespace Vault.Core.Model;

/// <summary>
/// JSON (UTF-8) encoding of decrypted payloads. Output goes into a <see cref="SecretBuffer"/> via
/// <see cref="SecretBufferWriter"/> so intermediate buffers are wiped. Input is authenticated
/// ciphertext, but is still parsed defensively: depth limit, no comments/trailing commas, and IP
/// entries are re-validated.
/// </summary>
public static class PayloadSerializer
{
    public static SecretBuffer Serialize(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return payload switch
        {
            WebLogin p => Write(p, PayloadJsonContext.Default.WebLogin),
            ServerLogin p => Write(p, PayloadJsonContext.Default.ServerLogin),
            SshKey p => Write(p, PayloadJsonContext.Default.SshKey),
            ApiKey p => Write(p, PayloadJsonContext.Default.ApiKey),
            SecureNote p => Write(p, PayloadJsonContext.Default.SecureNote),
            DatabaseCredential p => Write(p, PayloadJsonContext.Default.DatabaseCredential),
            _ => throw new ArgumentException("Unknown payload type.", nameof(payload)),
        };
    }

    /// <exception cref="VaultFormatException">The JSON does not describe a valid payload of <paramref name="type"/>.</exception>
    public static ItemPayload Deserialize(ItemType type, ReadOnlySpan<byte> json) => type switch
    {
        ItemType.WebLogin => Read(json, PayloadJsonContext.Default.WebLogin),
        ItemType.ServerLogin => Read(json, PayloadJsonContext.Default.ServerLogin),
        ItemType.SshKey => Read(json, PayloadJsonContext.Default.SshKey),
        ItemType.ApiKey => Read(json, PayloadJsonContext.Default.ApiKey),
        ItemType.SecureNote => Read(json, PayloadJsonContext.Default.SecureNote),
        ItemType.DatabaseCredential => Read(json, PayloadJsonContext.Default.DatabaseCredential),
        _ => throw new VaultFormatException("Unknown item type."),
    };

    public static SecretBuffer SerializeHost(Host host) => Write(host, PayloadJsonContext.Default.Host);

    public static Host DeserializeHost(ReadOnlySpan<byte> json) => Read(json, PayloadJsonContext.Default.Host);

    public static SecretBuffer SerializeLink(HostLink link) => Write(link, PayloadJsonContext.Default.HostLink);

    public static HostLink DeserializeLink(ReadOnlySpan<byte> json) => Read(json, PayloadJsonContext.Default.HostLink);

    private static SecretBuffer Write<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        using var writer = new SecretBufferWriter();
        using (var json = new Utf8JsonWriter(writer))
        {
            JsonSerializer.Serialize(json, value, typeInfo);
        }

        return writer.ToSecretBuffer();
    }

    private static T Read<T>(ReadOnlySpan<byte> json, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        try
        {
            return JsonSerializer.Deserialize(json, typeInfo) ?? throw new VaultFormatException("Payload is empty.");
        }
        catch (JsonException)
        {
            // Never include the JSON (it is decrypted vault content) in the message.
            throw new VaultFormatException("Payload is not valid.");
        }
    }
}

/// <summary>IP entries serialize as <c>{"value":"10.0.4.0/24","label":"private"}</c> and are re-validated on read.</summary>
internal sealed class IpEntryJsonConverter : JsonConverter<IpEntry>
{
    public override IpEntry Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException();
        }

        string? value = null;
        string? label = null;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException();
            }

            var name = reader.GetString();
            reader.Read();
            switch (name)
            {
                case "value":
                    value = reader.GetString();
                    break;
                case "label":
                    label = reader.TokenType == JsonTokenType.Null ? null : reader.GetString();
                    break;
                default:
                    reader.Skip();
                    break;
            }
        }

        return IpEntry.TryParse(value, out var entry, label) ? entry : throw new JsonException();
    }

    public override void Write(Utf8JsonWriter writer, IpEntry value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WriteString("value", value.Value);
        if (value.Label is not null)
        {
            writer.WriteString("label", value.Label);
        }

        writer.WriteEndObject();
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    MaxDepth = 16,
    AllowTrailingCommas = false,
    ReadCommentHandling = JsonCommentHandling.Disallow,
    NumberHandling = JsonNumberHandling.Strict,
    UseStringEnumConverter = true,
    Converters = [typeof(IpEntryJsonConverter)])]
[JsonSerializable(typeof(WebLogin))]
[JsonSerializable(typeof(ServerLogin))]
[JsonSerializable(typeof(SshKey))]
[JsonSerializable(typeof(ApiKey))]
[JsonSerializable(typeof(SecureNote))]
[JsonSerializable(typeof(DatabaseCredential))]
[JsonSerializable(typeof(Host))]
[JsonSerializable(typeof(HostLink))]
internal sealed partial class PayloadJsonContext : JsonSerializerContext
{
}

/// <summary>
/// <see cref="IBufferWriter{T}"/> over pinned arrays. Every buffer it grows out of is wiped, and
/// <see cref="ToSecretBuffer"/> returns an exact-length copy.
/// </summary>
public sealed class SecretBufferWriter : IBufferWriter<byte>, IDisposable
{
    private const int InitialSize = 512;
    private byte[] _buffer = GC.AllocateArray<byte>(InitialSize, pinned: true);
    private int _written;
    private bool _disposed;

    public int WrittenCount => _written;

    public void Advance(int count)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (_written + count > _buffer.Length)
        {
            throw new InvalidOperationException("Advanced past the end of the buffer.");
        }

        _written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buffer.AsMemory(_written);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buffer.AsSpan(_written);
    }

    public SecretBuffer ToSecretBuffer()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return SecretBuffer.CopyOf(_buffer.AsSpan(0, _written));
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_buffer);
            _disposed = true;
        }
    }

    private void Ensure(int sizeHint)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var needed = Math.Max(sizeHint, 1);
        if (_buffer.Length - _written >= needed)
        {
            return;
        }

        var newSize = Math.Max(checked(_buffer.Length * 2), checked(_written + needed));
        if (newSize > Crypto.Aead.MaxPlaintextBytes)
        {
            throw new InvalidOperationException("Payload exceeds the maximum record size.");
        }

        var next = GC.AllocateArray<byte>(newSize, pinned: true);
        _buffer.AsSpan(0, _written).CopyTo(next);
        CryptographicOperations.ZeroMemory(_buffer);
        _buffer = next;
    }
}
