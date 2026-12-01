using Vault.Core.Updates;

namespace Vault.Presentation.Services;

/// <summary>
/// Build-time update feed configuration. Both values empty = update checks are unavailable in this
/// build (development default). The private signing key is never in the repo or the app.
/// </summary>
public sealed record UpdateFeed(Uri? ManifestUrl, ReadOnlyMemory<byte> PublicKey)
{
    public static UpdateFeed None { get; } = new(null, ReadOnlyMemory<byte>.Empty);

    public bool IsConfigured => ManifestUrl is { Scheme: "https" } && PublicKey.Length == UpdateVerifier.PublicKeySize;
}

public enum UpdateCheckOutcome
{
    Disabled,
    NotConfigured,
    UpToDate,
    UpdateAvailable,
    Failed,
}

public sealed record UpdateCheckResult(UpdateCheckOutcome Outcome, UpdateManifest? Manifest = null);

/// <summary>
/// Opt-in update check (CLAUDE.md rule 6, PLAN.md Phase 7). Sends one anonymous HTTPS GET for the
/// manifest and one for its signature; nothing about the vault or the user is sent. Only a newer,
/// correctly signed version is reported; nothing is downloaded or installed automatically.
/// </summary>
public sealed class UpdateChecker(HttpClient http, UpdateFeed feed)
{
    private const int MaxSignatureTextBytes = 512;

    public async Task<UpdateCheckResult> CheckAsync(Version current, bool enabled, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(current);
        if (!enabled)
        {
            return new UpdateCheckResult(UpdateCheckOutcome.Disabled);
        }

        if (!feed.IsConfigured)
        {
            return new UpdateCheckResult(UpdateCheckOutcome.NotConfigured);
        }

        try
        {
            var manifest = await GetLimitedAsync(feed.ManifestUrl!, UpdateVerifier.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
            var signatureText = await GetLimitedAsync(new Uri(feed.ManifestUrl! + ".sig"), MaxSignatureTextBytes, cancellationToken).ConfigureAwait(false);
            var signature = Convert.FromBase64String(System.Text.Encoding.ASCII.GetString(signatureText).Trim());

            var verified = UpdateVerifier.Verify(manifest, signature, feed.PublicKey.Span);
            if (verified is null)
            {
                return new UpdateCheckResult(UpdateCheckOutcome.Failed);
            }

            return verified.Version > current
                ? new UpdateCheckResult(UpdateCheckOutcome.UpdateAvailable, verified)
                : new UpdateCheckResult(UpdateCheckOutcome.UpToDate);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or FormatException or IOException or InvalidDataException)
        {
            return new UpdateCheckResult(UpdateCheckOutcome.Failed);
        }
    }

    private async Task<byte[]> GetLimitedAsync(Uri url, int maxBytes, CancellationToken cancellationToken)
    {
        if (url.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidDataException("Update feeds must use HTTPS.");
        }

        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > maxBytes)
        {
            throw new InvalidDataException("Response too large.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new InvalidDataException("Response too large.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
