using System.Globalization;
using System.Text.Json;
using NSec.Cryptography;
using Vault.Core.Crypto;

namespace Vault.Core.Updates;

/// <summary>A verified update announcement. Nothing is downloaded or installed automatically.</summary>
public sealed record UpdateManifest(Version Version, Uri DownloadUrl, string Sha256, DateTimeOffset Published);

/// <summary>
/// Verifies the signed update manifest (CRYPTO_SPEC §15): Ed25519 over
/// <c>L("update-manifest") || manifest bytes</c>, with the public key built into the app.
/// The JSON is parsed only after the signature verifies, and strictly:
/// <c>{"product":"NxtVault","version":"1.2.3","url":"https://…","sha256":"&lt;64 hex&gt;","published":"ISO-8601"}</c>.
/// </summary>
public static class UpdateVerifier
{
    public const int MaxManifestBytes = 16 * 1024;
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;
    public const string Label = "update-manifest";

    /// <returns>The manifest, or null if the signature or contents are invalid.</returns>
    public static UpdateManifest? Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (manifest.Length is 0 or > MaxManifestBytes || signature.Length != SignatureSize || publicKey.Length != PublicKeySize)
        {
            return null;
        }

        if (!PublicKey.TryImport(SignatureAlgorithm.Ed25519, publicKey, KeyBlobFormat.RawPublicKey, out var key) || key is null)
        {
            return null;
        }

        var message = new ByteWriter().Label(Label).Bytes(manifest).ToArray();
        if (!SignatureAlgorithm.Ed25519.Verify(key, message, signature))
        {
            return null;
        }

        return Parse(manifest.ToArray());
    }

    /// <summary>Signs a manifest (release tooling and tests only; the private key never ships).</summary>
    public static byte[] Sign(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> privateKey)
    {
        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None };
        using var key = Key.Import(SignatureAlgorithm.Ed25519, privateKey, KeyBlobFormat.RawPrivateKey, in parameters);
        return SignatureAlgorithm.Ed25519.Sign(key, new ByteWriter().Label(Label).Bytes(manifest).ToArray());
    }

    private static UpdateManifest? Parse(byte[] json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 2 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || Str(root, "product") != "NxtVault")
            {
                return null;
            }

            var versionText = Str(root, "version");
            var urlText = Str(root, "url");
            var sha = Str(root, "sha256");
            var publishedText = Str(root, "published");
            if (versionText is null || !Version.TryParse(versionText, out var version)
                || urlText is null || !Uri.TryCreate(urlText, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps || url.UserInfo.Length > 0
                || sha is null || sha.Length != 64 || !sha.All(Uri.IsHexDigit)
                || publishedText is null || !DateTimeOffset.TryParse(publishedText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var published))
            {
                return null;
            }

            return new UpdateManifest(version, url, sha.ToLowerInvariant(), published);
        }
        catch (JsonException)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static string? Str(JsonElement root, string name) =>
        root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
