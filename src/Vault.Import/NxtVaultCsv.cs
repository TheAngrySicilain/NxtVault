using System.Globalization;
using System.Text;
using Vault.Core;
using Vault.Core.Model;

namespace Vault.Import;

/// <summary>
/// NxtVault's own plaintext CSV export (PLAN.md §5.4), re-importable with every item type.
/// Cells that a spreadsheet would treat as a formula (starting with = + - @ tab CR) are prefixed
/// with an apostrophe (OWASP CSV-injection guidance); the importer removes that prefix again.
/// </summary>
public static class NxtVaultCsv
{
    public const string TypeColumn = "nxtvault_type";

    private static readonly string[] s_columns =
    [
        TypeColumn, "title", "url", "username", "password", "totp", "hostname", "ip", "port", "protocol", "environment",
        "service", "key_id", "secret", "endpoint", "scopes", "expires", "engine", "database", "connection_string",
        "private_key", "passphrase", "public_key", "fingerprint", "key_type", "body", "notes", "tags",
    ];

    private static readonly char[] s_formulaStarts = ['=', '+', '-', '@', '\t', '\r'];

    public static string Export(IEnumerable<VaultItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var sb = new StringBuilder();
        sb.AppendJoin(',', s_columns).Append("\r\n");
        foreach (var item in items)
        {
            var row = new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                [TypeColumn] = item.Type.ToString(),
                ["title"] = item.Payload.Title,
                ["notes"] = item.Payload.Notes,
                ["tags"] = Join(item.Payload.Tags),
            };
            switch (item.Payload)
            {
                case WebLogin p:
                    (row["url"], row["username"], row["password"], row["totp"]) = (Join(p.Urls), p.Username, p.Password, p.TotpSecret);
                    break;
                case ServerLogin p:
                    (row["hostname"], row["ip"], row["port"], row["protocol"], row["username"], row["password"], row["environment"]) =
                        (p.Hostname, Join(p.IpAddresses.Select(i => i.Value)), Num(p.Port), p.Protocol.ToString(), p.Username, p.Password, p.Environment);
                    break;
                case SshKey p:
                    (row["username"], row["private_key"], row["passphrase"], row["public_key"], row["fingerprint"], row["key_type"]) =
                        (p.Username, p.PrivateKey, p.Passphrase, p.PublicKey, p.Fingerprint, p.KeyType);
                    break;
                case ApiKey p:
                    (row["service"], row["key_id"], row["secret"], row["endpoint"], row["environment"], row["scopes"], row["expires"], row["ip"]) =
                        (p.Service, p.KeyId, p.Secret, p.EndpointUrl, p.Environment, Join(p.Scopes), p.ExpiresAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Join(p.AllowedIps.Select(i => i.Value)));
                    break;
                case SecureNote p:
                    row["body"] = p.Body;
                    break;
                case DatabaseCredential p:
                    (row["engine"], row["hostname"], row["ip"], row["port"], row["database"], row["username"], row["password"], row["connection_string"]) =
                        (p.Engine, p.Host, Join(p.IpAddresses.Select(i => i.Value)), Num(p.Port), p.Database, p.Username, p.Password, p.ConnectionString);
                    break;
            }

            sb.AppendJoin(',', s_columns.Select(c => Quote(Guard(row.GetValueOrDefault(c))))).Append("\r\n");
        }

        return sb.ToString();
    }

    internal static IReadOnlyList<ImportCandidate> BuildCandidates(ImportTable table)
    {
        var index = table.Headers.Select((h, i) => (h, i)).ToDictionary(x => x.h, x => x.i, StringComparer.Ordinal);
        var candidates = new List<ImportCandidate>();
        for (var r = 0; r < table.Rows.Count; r++)
        {
            string Raw(string column) => index.TryGetValue(column, out var c) ? Unguard(table.Cell(r, c)) : string.Empty;
            string? Opt(string column) => Raw(column) is { Length: > 0 } v ? v : null;
            var rowNumber = r + 2;
            var warnings = new List<string>();
            if (!Enum.TryParse<ItemType>(Raw(TypeColumn), out var type) || !Enum.IsDefined(type))
            {
                warnings.Add($"Row {rowNumber}: unknown item type; the row was skipped.");
                continue;
            }

            int? Port() => int.TryParse(Raw("port"), NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is >= 1 and <= 65535 ? p : null;
            IReadOnlyList<IpEntry> Ips() => ImportMapper.ParseIps(Raw("ip"), rowNumber, warnings);
            IReadOnlyList<string> List(string c) => ImportMapper.SplitList(Raw(c));

            ItemPayload payload = type switch
            {
                ItemType.WebLogin => new WebLogin { Urls = List("url"), Username = Opt("username"), Password = Opt("password"), TotpSecret = Opt("totp") },
                ItemType.ServerLogin => new ServerLogin
                {
                    Hostname = Opt("hostname"),
                    IpAddresses = Ips(),
                    Port = Port(),
                    Protocol = Enum.TryParse<ServerProtocol>(Raw("protocol"), out var proto) ? proto : ServerProtocol.Ssh,
                    Username = Opt("username"),
                    Password = Opt("password"),
                    Environment = Opt("environment"),
                },
                ItemType.SshKey => new SshKey { Username = Opt("username"), PrivateKey = Opt("private_key"), Passphrase = Opt("passphrase"), PublicKey = Opt("public_key"), Fingerprint = Opt("fingerprint"), KeyType = Opt("key_type") },
                ItemType.ApiKey => new ApiKey
                {
                    Service = Opt("service"),
                    KeyId = Opt("key_id"),
                    Secret = Opt("secret"),
                    EndpointUrl = Opt("endpoint"),
                    Environment = Opt("environment"),
                    Scopes = List("scopes"),
                    ExpiresAt = ImportMapper.ParseDate(Raw("expires"), rowNumber, warnings),
                    AllowedIps = Ips(),
                },
                ItemType.SecureNote => new SecureNote { Body = Opt("body") },
                _ => new DatabaseCredential
                {
                    Engine = Opt("engine"),
                    Host = Opt("hostname"),
                    IpAddresses = Ips(),
                    Port = Port(),
                    Database = Opt("database"),
                    Username = Opt("username"),
                    Password = Opt("password"),
                    ConnectionString = Opt("connection_string"),
                },
            };

            payload = payload with { Notes = Opt("notes"), Tags = List("tags") };
            payload = payload with { Title = Opt("title") ?? ImportMapper.FallbackTitle(payload, candidates.Count + 1) };
            candidates.Add(new ImportCandidate(rowNumber, payload, warnings));
        }

        return candidates;
    }

    internal static string Guard(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return Array.IndexOf(s_formulaStarts, value[0]) >= 0 ? "'" + value : value;
    }

    internal static string Unguard(string value) =>
        value.Length >= 2 && value[0] == '\'' && Array.IndexOf(s_formulaStarts, value[1]) >= 0 ? value[1..] : value;

    private static string Quote(string value) => "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    private static string? Join(IEnumerable<string> values) => string.Join('\n', values) is { Length: > 0 } s ? s : null;

    private static string? Num(int? value) => value?.ToString(CultureInfo.InvariantCulture);
}
