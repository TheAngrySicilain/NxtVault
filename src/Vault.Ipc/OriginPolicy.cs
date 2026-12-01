using System.Globalization;
using System.Net;

namespace Vault.Ipc;

/// <summary>
/// Origin rules from IPC_PROTOCOL §7: the page origin must be exactly <c>https://host[:port]</c>;
/// an item matches only through an https URL on the same site (eTLD+1 via the Public Suffix List,
/// or the identical IP literal). http never matches.
/// </summary>
public static class OriginPolicy
{
    private const int MaxOriginLength = 300;

    /// <summary>Parses a page origin. Returns the normalized host, or null if the origin is not allowed.</summary>
    public static string? ParseOrigin(string? origin)
    {
        if (string.IsNullOrEmpty(origin) || origin.Length > MaxOriginLength || !origin.StartsWith("https://", StringComparison.Ordinal))
        {
            return null;
        }

        var authority = origin["https://".Length..];
        if (authority.Length == 0 || authority.IndexOfAny(['/', '?', '#', '@', '\\', ' ', '%']) >= 0)
        {
            return null;
        }

        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length > 0)
        {
            return null;
        }

        return NormalizeHost(uri);
    }

    /// <summary>Site of a host: the registrable domain, or the canonical IP for IP literals. Null if none.</summary>
    public static string? SiteOf(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        var bare = host.Trim('[', ']');
        if (IPAddress.TryParse(bare, out var ip) && (bare.Contains(':', StringComparison.Ordinal) || bare.Count(c => c == '.') == 3))
        {
            return ip.ToString().ToLowerInvariant();
        }

        return PublicSuffixList.Default.GetRegistrableDomain(host);
    }

    /// <summary>True if any of the item's URLs is https (or has no scheme) on the same site as <paramref name="originHost"/>.</summary>
    public static bool Matches(IEnumerable<string> itemUrls, string originHost)
    {
        ArgumentNullException.ThrowIfNull(itemUrls);
        var originSite = SiteOf(originHost);
        if (originSite is null)
        {
            return false;
        }

        foreach (var url in itemUrls)
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                continue;
            }

            var candidate = url.Contains("://", StringComparison.Ordinal) ? url.Trim() : "https://" + url.Trim();
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                continue;
            }

            var host = NormalizeHost(uri);
            if (host is not null && string.Equals(SiteOf(host), originSite, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string? NormalizeHost(Uri uri)
    {
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            return IPAddress.TryParse(uri.Host.Trim('[', ']'), out var ip) ? ip.ToString().ToLowerInvariant() : null;
        }

        if (uri.HostNameType != UriHostNameType.Dns)
        {
            return null;
        }

        string idnHost;
        try
        {
            idnHost = uri.IdnHost;
        }
        catch (UriFormatException)
        {
            return null; // hosts that cannot be converted to ASCII (found by fuzzing)
        }

        return PublicSuffixList.NormalizeHost(idnHost.ToLower(CultureInfo.InvariantCulture));
    }
}
