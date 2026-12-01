using System.Globalization;
using Vault.Core;
using Vault.Core.Model;

namespace Vault.Import;

public enum BrowserProfile
{
    None,
    Chromium,
    Firefox,
    Safari,
    Bitwarden,
    LastPass,
    NxtVault,
}

/// <summary>Import target fields (keys used in <see cref="ColumnMapping"/>).</summary>
public static class ImportFields
{
    public static IReadOnlyList<string> For(ItemType type) => type switch
    {
        ItemType.WebLogin => ["title", "url", "username", "password", "totp", "notes", "tags"],
        ItemType.ServerLogin => ["title", "hostname", "ip", "port", "protocol", "username", "password", "environment", "notes", "tags"],
        ItemType.SshKey => ["title", "username", "privatekey", "passphrase", "publickey", "notes", "tags"],
        ItemType.ApiKey => ["title", "service", "keyid", "secret", "endpoint", "environment", "scopes", "expires", "ip", "notes", "tags"],
        ItemType.SecureNote => ["title", "body", "tags"],
        ItemType.DatabaseCredential => ["title", "engine", "host", "ip", "port", "database", "username", "password", "connstr", "notes", "tags"],
        _ => [],
    };

    public static string Label(string field) => field switch
    {
        "url" => "Website / URL",
        "totp" => "TOTP secret",
        "ip" => "IP addresses",
        "keyid" => "Key ID",
        "privatekey" => "Private key",
        "publickey" => "Public key",
        "connstr" => "Connection string",
        "endpoint" => "Endpoint URL",
        _ => CultureInfo.InvariantCulture.TextInfo.ToTitleCase(field),
    };
}

/// <summary>Target field → source column index.</summary>
public sealed record ColumnMapping(IReadOnlyDictionary<string, int> Columns)
{
    public int? this[string field] => Columns.TryGetValue(field, out var c) ? c : null;
}

public sealed record ImportCandidate(int SourceRow, ItemPayload Payload, IReadOnlyList<string> Warnings);

public static class ImportMapper
{
    private static readonly Dictionary<string, string[]> s_synonyms = new(StringComparer.Ordinal)
    {
        ["title"] = ["title", "name", "account", "entry", "site", "item", "label"],
        ["url"] = ["url", "urls", "website", "web site", "uri", "login_uri", "login uri", "link"],
        ["username"] = ["username", "user name", "user", "login", "login_username", "email", "e-mail", "userid", "user id"],
        ["password"] = ["password", "pass", "pwd", "login_password", "passwd"],
        ["totp"] = ["totp", "otp", "otpauth", "otp secret", "login_totp", "2fa", "mfa", "authenticator"],
        ["notes"] = ["notes", "note", "comment", "comments", "extra", "description"],
        ["tags"] = ["tags", "tag", "folder", "grouping", "group", "category"],
        ["hostname"] = ["hostname", "host name", "host", "server", "fqdn", "dns"],
        ["host"] = ["host", "hostname", "server"],
        ["ip"] = ["ip", "ips", "ip address", "ip addresses", "ipaddress", "address", "addresses", "allowed ips", "source ips"],
        ["port"] = ["port"],
        ["protocol"] = ["protocol", "proto"],
        ["environment"] = ["environment", "env", "stage"],
        ["service"] = ["service", "provider", "vendor"],
        ["keyid"] = ["key id", "keyid", "access key", "access key id", "client id", "key name"],
        ["secret"] = ["secret", "api key", "apikey", "key", "token", "secret key", "client secret"],
        ["endpoint"] = ["endpoint", "api url", "base url", "endpoint url"],
        ["scopes"] = ["scopes", "scope", "permissions"],
        ["expires"] = ["expires", "expiry", "expiration", "expires at", "valid until"],
        ["engine"] = ["engine", "db type", "database type", "dbms"],
        ["database"] = ["database", "db", "dbname", "database name", "schema"],
        ["connstr"] = ["connection string", "connectionstring", "conn string", "dsn"],
        ["privatekey"] = ["private key", "privatekey", "key"],
        ["passphrase"] = ["passphrase", "key password"],
        ["publickey"] = ["public key", "publickey"],
        ["body"] = ["body", "note", "notes", "text", "content"],
    };

    public static BrowserProfile DetectProfile(IReadOnlyList<string> headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var set = headers.Select(h => h.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        if (headers.Count > 0 && headers[0] == NxtVaultCsv.TypeColumn)
        {
            return BrowserProfile.NxtVault;
        }

        if (set.IsSupersetOf(["url", "username", "password", "httprealm", "formactionorigin"]))
        {
            return BrowserProfile.Firefox;
        }

        if (set.IsSupersetOf(["title", "url", "username", "password", "otpauth"]))
        {
            return BrowserProfile.Safari;
        }

        if (set.IsSupersetOf(["login_uri", "login_username", "login_password"]))
        {
            return BrowserProfile.Bitwarden;
        }

        if (set.IsSupersetOf(["url", "username", "password", "extra", "grouping"]))
        {
            return BrowserProfile.LastPass;
        }

        if (set.IsSupersetOf(["name", "url", "username", "password"]))
        {
            return BrowserProfile.Chromium;
        }

        return BrowserProfile.None;
    }

    /// <summary>Best-guess mapping from header names; each column is used at most once.</summary>
    public static ColumnMapping AutoMap(IReadOnlyList<string> headers, ItemType type)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var normalized = headers.Select(h => h.Trim().ToLowerInvariant().Replace('_', ' ')).ToList();
        var used = new HashSet<int>();
        var map = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var field in ImportFields.For(type))
        {
            if (!s_synonyms.TryGetValue(field, out var names))
            {
                continue;
            }

            foreach (var name in names)
            {
                var index = normalized.FindIndex(h => h == name.Replace('_', ' '));
                if (index >= 0 && used.Add(index))
                {
                    map[field] = index;
                    break;
                }
            }
        }

        return new ColumnMapping(map);
    }

    public static IReadOnlyList<ImportCandidate> BuildCandidates(ImportTable table, ColumnMapping mapping, ItemType type)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(mapping);
        if (table.Format == ImportFormat.NxtVaultExport)
        {
            return NxtVaultCsv.BuildCandidates(table);
        }

        var candidates = new List<ImportCandidate>();
        for (var r = 0; r < table.Rows.Count; r++)
        {
            string Get(string field) => mapping[field] is { } c ? table.Cell(r, c).Trim() : string.Empty;
            string? Opt(string field) => Get(field) is { Length: > 0 } v ? v : null;

            // Secrets keep their exact value (leading/trailing spaces can be significant).
            string? Secret(string field) => mapping[field] is { } c && table.Cell(r, c).Length > 0 ? table.Cell(r, c) : null;

            if (table.Rows[r].All(string.IsNullOrWhiteSpace))
            {
                continue;
            }

            var warnings = new List<string>();
            var rowNumber = r + 2; // 1-based, plus header row
            int? Port()
            {
                var raw = Get("port");
                if (raw.Length == 0)
                {
                    return null;
                }

                if (int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is >= 1 and <= 65535)
                {
                    return p;
                }

                warnings.Add($"Row {rowNumber}: the port is not a number from 1 to 65535 and was skipped.");
                return null;
            }

            IReadOnlyList<IpEntry> Ips() => ParseIps(Get("ip"), rowNumber, warnings);
            IReadOnlyList<string> List(string field) => SplitList(Get(field));

            ItemPayload payload = type switch
            {
                ItemType.WebLogin => new WebLogin
                {
                    Urls = List("url"),
                    Username = Opt("username"),
                    Password = Secret("password"),
                    TotpSecret = TotpSecret(Opt("totp")),
                },
                ItemType.ServerLogin => new ServerLogin
                {
                    Hostname = Opt("hostname"),
                    IpAddresses = Ips(),
                    Port = Port(),
                    Protocol = Enum.TryParse<ServerProtocol>(Get("protocol"), ignoreCase: true, out var proto) ? proto : ServerProtocol.Ssh,
                    Username = Opt("username"),
                    Password = Secret("password"),
                    Environment = Opt("environment"),
                },
                ItemType.SshKey => new SshKey { Username = Opt("username"), PrivateKey = Secret("privatekey"), Passphrase = Secret("passphrase"), PublicKey = Opt("publickey") },
                ItemType.ApiKey => new ApiKey
                {
                    Service = Opt("service"),
                    KeyId = Opt("keyid"),
                    Secret = Secret("secret"),
                    EndpointUrl = Opt("endpoint"),
                    Environment = Opt("environment"),
                    Scopes = List("scopes"),
                    ExpiresAt = ParseDate(Get("expires"), rowNumber, warnings),
                    AllowedIps = Ips(),
                },
                ItemType.SecureNote => new SecureNote { Body = Secret("body") },
                ItemType.DatabaseCredential => new DatabaseCredential
                {
                    Engine = Opt("engine"),
                    Host = Opt("host"),
                    IpAddresses = Ips(),
                    Port = Port(),
                    Database = Opt("database"),
                    Username = Opt("username"),
                    Password = Secret("password"),
                    ConnectionString = Secret("connstr"),
                },
                _ => throw new ArgumentOutOfRangeException(nameof(type)),
            };

            payload = payload with { Notes = Secret("notes"), Tags = List("tags") };
            payload = payload with { Title = Opt("title") ?? FallbackTitle(payload, candidates.Count + 1) };
            candidates.Add(new ImportCandidate(rowNumber, payload, warnings));
        }

        return candidates;
    }

    internal static IReadOnlyList<IpEntry> ParseIps(string raw, int rowNumber, List<string> warnings)
    {
        var entries = new List<IpEntry>();
        foreach (var token in raw.Split([',', ';', ' ', '\n', '\r', '|'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IpEntry.TryParse(token, out var entry))
            {
                entries.Add(entry);
            }
            else
            {
                warnings.Add($"Row {rowNumber}: a value in the IP column is not a valid IP address or range and was skipped.");
            }
        }

        return entries;
    }

    internal static IReadOnlyList<string> SplitList(string raw) =>
        raw.Length == 0 ? [] : raw.Split(['\n', '\r', '|', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    internal static DateTimeOffset? ParseDate(string raw, int rowNumber, List<string> warnings)
    {
        if (raw.Length == 0)
        {
            return null;
        }

        if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
        {
            return date.ToUniversalTime();
        }

        warnings.Add($"Row {rowNumber}: the expiry date was not recognized and was skipped.");
        return null;
    }

    /// <summary>Accepts a bare Base32 secret or an otpauth:// URI (Safari, Bitwarden) and keeps the secret.</summary>
    internal static string? TotpSecret(string? value)
    {
        if (value is null || !value.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            return value;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return null;
        }

        foreach (var pair in uri.Query.TrimStart('?').Split('&'))
        {
            var parts = pair.Split('=', 2);
            if (parts.Length == 2 && parts[0].Equals("secret", StringComparison.OrdinalIgnoreCase))
            {
                return Uri.UnescapeDataString(parts[1]);
            }
        }

        return null;
    }

    internal static string FallbackTitle(ItemPayload payload, int ordinal) => payload switch
    {
        WebLogin w when w.Urls.Count > 0 && DuplicateDetector.SiteOf(w.Urls[0]) is { } site => site,
        ServerLogin s when s.Hostname is not null => s.Hostname,
        ServerLogin s when s.IpAddresses.Count > 0 => s.IpAddresses[0].Value,
        DatabaseCredential d when d.Host is not null => d.Host,
        ApiKey a when a.Service is not null => a.Service,
        _ => "Imported item " + ordinal.ToString(CultureInfo.InvariantCulture),
    };
}

public enum DuplicateAction
{
    Skip,
    Merge,
    KeepBoth,
}

/// <summary>Finds items that already exist (same site + username, same host + username, ...).</summary>
public static class DuplicateDetector
{
    public static string? Key(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        static string L(string? s) => (s ?? string.Empty).Trim().ToLowerInvariant();
        return payload switch
        {
            WebLogin w when w.Urls.Count > 0 && SiteOf(w.Urls[0]) is { } site => $"web|{site}|{L(w.Username)}",
            WebLogin w => $"web-title|{L(w.Title)}|{L(w.Username)}",
            ServerLogin s => $"srv|{L(s.Hostname ?? (s.IpAddresses.Count > 0 ? s.IpAddresses[0].Value : s.Title))}|{L(s.Username)}",
            DatabaseCredential d => $"db|{L(d.Host ?? (d.IpAddresses.Count > 0 ? d.IpAddresses[0].Value : d.Title))}|{L(d.Database)}|{L(d.Username)}",
            ApiKey a => $"api|{L(a.Service ?? a.Title)}|{L(a.KeyId)}",
            SshKey k when k.Fingerprint is not null => $"ssh|{k.Fingerprint}",
            SshKey k => $"ssh-title|{L(k.Title)}",
            SecureNote n => $"note|{L(n.Title)}",
            _ => null,
        };
    }

    /// <summary>For each candidate: the id of an existing duplicate, or null.</summary>
    public static IReadOnlyList<Guid?> FindExisting(IReadOnlyList<ImportCandidate> candidates, IEnumerable<VaultItem> existing)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        var byKey = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach (var item in existing)
        {
            if (Key(item.Payload) is { } key)
            {
                byKey.TryAdd(key, item.Id);
            }
        }

        return [.. candidates.Select(c => Key(c.Payload) is { } k && byKey.TryGetValue(k, out var id) ? id : (Guid?)null)];
    }

    /// <summary>Indexes of candidates that repeat an earlier candidate in the same file.</summary>
    public static IReadOnlySet<int> FindRepeatsWithinFile(IReadOnlyList<ImportCandidate> candidates)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var repeats = new HashSet<int>();
        for (var i = 0; i < candidates.Count; i++)
        {
            if (Key(candidates[i].Payload) is { } key && !seen.Add(key))
            {
                repeats.Add(i);
            }
        }

        return repeats;
    }

    /// <summary>"https://www.Example.com/login" → "example.com". Null if not a URL.</summary>
    public static string? SiteOf(string url)
    {
        ArgumentNullException.ThrowIfNull(url);
        var candidate = url.Contains("://", StringComparison.Ordinal) ? url : "https://" + url;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            return null;
        }

        string host;
        try
        {
            host = uri.IdnHost.ToLowerInvariant();
        }
        catch (UriFormatException)
        {
            return null; // not convertible to ASCII
        }
        return host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;
    }
}

/// <summary>Merging an imported item into an existing one: imported non-empty values win; lists are unioned; notes are kept from both.</summary>
public static class ImportMerge
{
    public static ItemPayload Merge(ItemPayload existing, ItemPayload incoming)
    {
        ArgumentNullException.ThrowIfNull(existing);
        ArgumentNullException.ThrowIfNull(incoming);
        if (existing.Type != incoming.Type)
        {
            return existing;
        }

        static string? Pick(string? a, string? b) => string.IsNullOrEmpty(b) ? a : b;
        static IReadOnlyList<T> Union<T>(IReadOnlyList<T> a, IReadOnlyList<T> b) => [.. a.Concat(b).Distinct()];
        var notes = string.IsNullOrEmpty(incoming.Notes) || incoming.Notes == existing.Notes
            ? existing.Notes
            : string.IsNullOrEmpty(existing.Notes) ? incoming.Notes : existing.Notes + "\n\n" + incoming.Notes;

        ItemPayload merged = (existing, incoming) switch
        {
            (WebLogin e, WebLogin i) => e with { Urls = Union(e.Urls, i.Urls), Username = Pick(e.Username, i.Username), Password = Pick(e.Password, i.Password), TotpSecret = Pick(e.TotpSecret, i.TotpSecret) },
            (ServerLogin e, ServerLogin i) => e with { Hostname = Pick(e.Hostname, i.Hostname), IpAddresses = Union(e.IpAddresses, i.IpAddresses), Port = i.Port ?? e.Port, Username = Pick(e.Username, i.Username), Password = Pick(e.Password, i.Password), Environment = Pick(e.Environment, i.Environment) },
            (SshKey e, SshKey i) => e with { PrivateKey = Pick(e.PrivateKey, i.PrivateKey), Passphrase = Pick(e.Passphrase, i.Passphrase), PublicKey = Pick(e.PublicKey, i.PublicKey), Fingerprint = Pick(e.Fingerprint, i.Fingerprint), KeyType = Pick(e.KeyType, i.KeyType), Username = Pick(e.Username, i.Username) },
            (ApiKey e, ApiKey i) => e with { Service = Pick(e.Service, i.Service), KeyId = Pick(e.KeyId, i.KeyId), Secret = Pick(e.Secret, i.Secret), EndpointUrl = Pick(e.EndpointUrl, i.EndpointUrl), Environment = Pick(e.Environment, i.Environment), Scopes = Union(e.Scopes, i.Scopes), ExpiresAt = i.ExpiresAt ?? e.ExpiresAt, AllowedIps = Union(e.AllowedIps, i.AllowedIps) },
            (SecureNote e, SecureNote i) => e with { Body = string.IsNullOrEmpty(i.Body) || i.Body == e.Body ? e.Body : (e.Body + "\n\n" + i.Body) },
            (DatabaseCredential e, DatabaseCredential i) => e with { Engine = Pick(e.Engine, i.Engine), Host = Pick(e.Host, i.Host), IpAddresses = Union(e.IpAddresses, i.IpAddresses), Port = i.Port ?? e.Port, Database = Pick(e.Database, i.Database), Username = Pick(e.Username, i.Username), Password = Pick(e.Password, i.Password), ConnectionString = Pick(e.ConnectionString, i.ConnectionString) },
            _ => existing,
        };

        return merged with { Notes = notes, Tags = Union(existing.Tags, incoming.Tags) };
    }
}
