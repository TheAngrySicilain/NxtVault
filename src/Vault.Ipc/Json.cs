using System.Text.Json;
using Vault.Core.Crypto;
using Vault.Core.Model;

namespace Vault.Ipc;

/// <summary>Strict JSON helpers for IPC frames: depth ≤ 4, bounded strings, exact Base64 lengths.</summary>
internal static class Json
{
    public const int MaxString = 4096;
    private static readonly JsonDocumentOptions s_options = new() { MaxDepth = 4, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow };

    public static JsonDocument Parse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            var doc = JsonDocument.Parse(utf8, s_options);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                doc.Dispose();
                throw new IpcProtocolException("Frame is not a JSON object.");
            }

            return doc;
        }
        catch (JsonException ex)
        {
            throw new IpcProtocolException("Frame is not valid JSON.", ex);
        }
    }

    public static string? String(JsonElement root, string name, int maxLength = MaxString)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new IpcProtocolException($"Field '{name}' must be a string.");
        }

        string s;
        try
        {
            s = value.GetString()!;
        }
        catch (InvalidOperationException ex)
        {
            // Invalid UTF-8 inside a JSON string is only detected on read (found by fuzzing).
            throw new IpcProtocolException($"Field '{name}' is not valid text.", ex);
        }

        return s.Length <= maxLength ? s : throw new IpcProtocolException($"Field '{name}' is too long.");
    }

    public static string RequiredString(JsonElement root, string name, int maxLength = MaxString) =>
        String(root, name, maxLength) ?? throw new IpcProtocolException($"Field '{name}' is required.");

    public static byte[] Base64(JsonElement root, string name, int exactLength)
    {
        var text = RequiredString(root, name, 4 * ((exactLength + 2) / 3));
        var bytes = new byte[exactLength];
        return Convert.TryFromBase64String(text, bytes, out var written) && written == exactLength
            ? bytes
            : throw new IpcProtocolException($"Field '{name}' must be {exactLength} bytes of Base64.");
    }

    public static byte[] Base64Any(JsonElement root, string name, int maxLength)
    {
        var text = RequiredString(root, name, 4 * ((maxLength + 2) / 3) + 4);
        try
        {
            var bytes = Convert.FromBase64String(text);
            return bytes.Length <= maxLength ? bytes : throw new IpcProtocolException($"Field '{name}' is too long.");
        }
        catch (FormatException ex)
        {
            throw new IpcProtocolException($"Field '{name}' is not valid Base64.", ex);
        }
    }

    public static ulong UInt64(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetUInt64(out var n)
            ? n
            : throw new IpcProtocolException($"Field '{name}' must be a non-negative integer.");

    public static int? Int(JsonElement root, string name) =>
        !root.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null
            ? null
            : value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var n) ? n : throw new IpcProtocolException($"Field '{name}' must be an integer.");

    /// <summary>Writes a JSON object into a wiped buffer (responses may contain passwords).</summary>
    public static SecretBuffer Write(Action<Utf8JsonWriter> body)
    {
        using var buffer = new SecretBufferWriter();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            body(writer);
            writer.WriteEndObject();
        }

        return buffer.ToSecretBuffer();
    }

    public static byte[] WritePlain(Action<Utf8JsonWriter> body)
    {
        using var secret = Write(body);
        return secret.ReadOnlySpan.ToArray();
    }
}
