using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Vault.Core.Model;
using Vault.Import.Text;

namespace Vault.Import.Ssh;

/// <summary>
/// Reads OpenSSH private keys, PEM keys, PuTTY .ppk files and .pub lines into an
/// <see cref="SshKey"/> item. Only the public part is parsed (for key type and the SHA256
/// fingerprint); encrypted private keys are stored as-is and never decrypted.
/// </summary>
public static class SshKeyParser
{
    private const string OpenSshBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private const string OpenSshEnd = "-----END OPENSSH PRIVATE KEY-----";
    private static readonly byte[] s_openSshMagic = "openssh-key-v1\0"u8.ToArray();

    public static bool LooksLikeKey(ReadOnlySpan<byte> bytes)
    {
        var head = Encoding.ASCII.GetString(bytes[..Math.Min(bytes.Length, 64)]);
        return head.StartsWith("-----BEGIN", StringComparison.Ordinal)
            || head.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal)
            || head.StartsWith("ssh-", StringComparison.Ordinal)
            || head.StartsWith("ecdsa-sha2-", StringComparison.Ordinal)
            || head.StartsWith("sk-", StringComparison.Ordinal);
    }

    public static SshKey Parse(byte[] bytes, string fileName)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length > ImportLimits.MaxSshKeyFileBytes)
        {
            throw new ImportFormatException("The key file is too large.");
        }

        var text = TextDecoding.Decode(bytes).Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
        var title = Path.GetFileNameWithoutExtension(fileName);
        if (text.StartsWith(OpenSshBegin, StringComparison.Ordinal))
        {
            return ParseOpenSsh(text, title);
        }

        if (text.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
        {
            return ParsePpk(text, title);
        }

        if (text.StartsWith("-----BEGIN ", StringComparison.Ordinal))
        {
            return ParsePem(text, title);
        }

        if (!text.Contains('\n', StringComparison.Ordinal))
        {
            return ParsePublicLine(text, title);
        }

        throw new ImportFormatException("The file is not a recognized SSH key.");
    }

    /// <summary>"SHA256:" + unpadded Base64 of SHA-256(public key blob), as printed by ssh-keygen -l.</summary>
    public static string Fingerprint(ReadOnlySpan<byte> publicKeyBlob) =>
        "SHA256:" + Convert.ToBase64String(SHA256.HashData(publicKeyBlob)).TrimEnd('=');

    private static SshKey ParseOpenSsh(string text, string title)
    {
        // Search after the BEGIN marker: the markers' dashes can overlap (found by fuzzing).
        var end = text.IndexOf(OpenSshEnd, OpenSshBegin.Length, StringComparison.Ordinal);
        if (end < 0)
        {
            throw new ImportFormatException("The OpenSSH key is truncated.");
        }

        var body = Base64(text[OpenSshBegin.Length..end]);
        if (!body.AsSpan().StartsWith(s_openSshMagic))
        {
            throw new ImportFormatException("The OpenSSH key header is invalid.");
        }

        var reader = new SshReader(body.AsSpan(s_openSshMagic.Length).ToArray());
        var cipher = Encoding.ASCII.GetString(reader.ReadString());
        reader.ReadString(); // kdf name
        reader.ReadString(); // kdf options
        var keys = reader.ReadUInt32();
        if (keys != 1)
        {
            throw new ImportFormatException("Only single-key OpenSSH files are supported.");
        }

        var blob = reader.ReadString();
        var (type, _) = BlobType(blob);
        return new SshKey
        {
            Title = title,
            PrivateKey = text[..(end + OpenSshEnd.Length)] + "\n",
            PublicKey = type + " " + Convert.ToBase64String(blob),
            Fingerprint = Fingerprint(blob),
            KeyType = FriendlyType(type),
            Notes = cipher == "none" ? null : "Private key is passphrase-protected.",
        };
    }

    private static SshKey ParsePpk(string text, string title)
    {
        var lines = text.Split('\n');
        string? Header(string name) => lines.FirstOrDefault(l => l.StartsWith(name + ":", StringComparison.Ordinal))?[(name.Length + 1)..].Trim();

        var publicLinesIndex = Array.FindIndex(lines, l => l.StartsWith("Public-Lines:", StringComparison.Ordinal));
        if (publicLinesIndex < 0 || !int.TryParse(lines[publicLinesIndex][13..].Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var count)
            || count is < 1 or > 64 || publicLinesIndex + count >= lines.Length)
        {
            throw new ImportFormatException("The PuTTY key file is malformed.");
        }

        var blob = Base64(string.Concat(lines.Skip(publicLinesIndex + 1).Take(count)));
        var (type, _) = BlobType(blob);
        var comment = Header("Comment");
        return new SshKey
        {
            Title = string.IsNullOrWhiteSpace(comment) ? title : comment,
            PrivateKey = text + "\n",
            PublicKey = type + " " + Convert.ToBase64String(blob) + (string.IsNullOrWhiteSpace(comment) ? string.Empty : " " + comment),
            Fingerprint = Fingerprint(blob),
            KeyType = FriendlyType(type),
            Notes = Header("Encryption") is "none" or null ? "PuTTY (.ppk) key." : "PuTTY (.ppk) key, passphrase-protected.",
        };
    }

    private static SshKey ParsePem(string text, string title)
    {
        var encrypted = text.Contains("ENCRYPTED", StringComparison.Ordinal);
        string? type = text.StartsWith("-----BEGIN RSA", StringComparison.Ordinal) ? "rsa"
            : text.StartsWith("-----BEGIN EC", StringComparison.Ordinal) ? "ecdsa"
            : null;
        string? fingerprint = null;
        string? publicKey = null;
        if (!encrypted)
        {
            try
            {
                if (PublicFromPem(text) is { } derived)
                {
                    (type, publicKey, fingerprint) = derived;
                }
            }
            // Unknown curves surface as PlatformNotSupportedException / NotSupportedException (found by fuzzing).
            catch (Exception ex) when (ex is CryptographicException or ArgumentException or PlatformNotSupportedException or NotSupportedException)
            {
                // Unknown or unsupported PEM content: keep the key text, no fingerprint.
            }
        }

        return new SshKey
        {
            Title = title,
            PrivateKey = text + "\n",
            PublicKey = publicKey,
            Fingerprint = fingerprint,
            KeyType = type,
            Notes = encrypted ? "PEM key, passphrase-protected." : "PEM key.",
        };
    }

    private static SshKey ParsePublicLine(string text, string title)
    {
        var parts = text.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            throw new ImportFormatException("The public key line is malformed.");
        }

        var blob = Base64(parts[1]);
        var (type, _) = BlobType(blob);
        if (type != parts[0])
        {
            throw new ImportFormatException("The public key type does not match its data.");
        }

        return new SshKey
        {
            Title = parts.Length > 2 ? parts[2] : title,
            PublicKey = text,
            Fingerprint = Fingerprint(blob),
            KeyType = FriendlyType(type),
        };
    }

    private static (string, string, string)? PublicFromPem(string pem)
    {
        if (pem.Contains("RSA PRIVATE KEY", StringComparison.Ordinal) || pem.Contains("BEGIN PRIVATE KEY", StringComparison.Ordinal))
        {
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(pem);
                var p = rsa.ExportParameters(false);
                var blob = new SshWriter().String("ssh-rsa"u8).MpInt(p.Exponent!).MpInt(p.Modulus!).ToArray();
                return ("rsa", "ssh-rsa " + Convert.ToBase64String(blob), Fingerprint(blob));
            }
            catch (CryptographicException) when (!pem.Contains("RSA PRIVATE KEY", StringComparison.Ordinal))
            {
                // PKCS#8 that is not RSA: try EC below.
            }
        }

        using var ec = ECDsa.Create();
        ec.ImportFromPem(pem);
        var q = ec.ExportParameters(false);
        var curve = q.Curve.Oid.FriendlyName switch
        {
            "nistP256" or "ECDSA_P256" => "nistp256",
            "nistP384" or "ECDSA_P384" => "nistp384",
            "nistP521" or "ECDSA_P521" => "nistp521",
            _ => null,
        };
        if (curve is null)
        {
            return null;
        }

        var point = new byte[1 + q.Q.X!.Length + q.Q.Y!.Length];
        point[0] = 0x04;
        q.Q.X.CopyTo(point, 1);
        q.Q.Y.CopyTo(point, 1 + q.Q.X.Length);
        var name = "ecdsa-sha2-" + curve;
        var ecBlob = new SshWriter().String(Encoding.ASCII.GetBytes(name)).String(Encoding.ASCII.GetBytes(curve)).String(point).ToArray();
        return ("ecdsa", name + " " + Convert.ToBase64String(ecBlob), Fingerprint(ecBlob));
    }

    private static (string Type, byte[] Blob) BlobType(byte[] blob)
    {
        var reader = new SshReader(blob);
        var type = Encoding.ASCII.GetString(reader.ReadString());
        if (type.Length is 0 or > 64 || !type.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '@' or '.'))
        {
            throw new ImportFormatException("The key type is invalid.");
        }

        return (type, blob);
    }

    private static string FriendlyType(string type) => type switch
    {
        "ssh-ed25519" => "ed25519",
        "ssh-rsa" => "rsa",
        _ when type.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) => "ecdsa",
        _ when type.StartsWith("sk-", StringComparison.Ordinal) => "security key",
        _ => type,
    };

    private static byte[] Base64(string text)
    {
        var compact = new string(text.Where(c => !char.IsWhiteSpace(c)).ToArray());
        try
        {
            return Convert.FromBase64String(compact);
        }
        catch (FormatException ex)
        {
            throw new ImportFormatException("The key data is not valid Base64.", ex);
        }
    }

    /// <summary>Bounds-checked reader for SSH wire-format strings and integers.</summary>
    private sealed class SshReader(byte[] data)
    {
        private int _position;

        public uint ReadUInt32()
        {
            if (data.Length - _position < 4)
            {
                throw new ImportFormatException("The key data is truncated.");
            }

            var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(_position));
            _position += 4;
            return value;
        }

        public byte[] ReadString()
        {
            var length = ReadUInt32();
            if (length > (uint)(data.Length - _position))
            {
                throw new ImportFormatException("The key data is truncated.");
            }

            var value = data.AsSpan(_position, (int)length).ToArray();
            _position += (int)length;
            return value;
        }
    }

    private sealed class SshWriter
    {
        private readonly List<byte> _bytes = [];

        public SshWriter String(ReadOnlySpan<byte> value)
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(length, (uint)value.Length);
            _bytes.AddRange(length.ToArray());
            _bytes.AddRange(value.ToArray());
            return this;
        }

        /// <summary>Unsigned big-endian integer as an SSH mpint (leading zero if the high bit is set).</summary>
        public SshWriter MpInt(byte[] value)
        {
            var trimmed = value.AsSpan().TrimStart((byte)0);
            return (trimmed.Length > 0 && (trimmed[0] & 0x80) != 0) ? String([0, .. trimmed]) : String(trimmed);
        }

        public byte[] ToArray() => [.. _bytes];
    }
}
