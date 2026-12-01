using System.Globalization;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Import.Text;

namespace Vault.Import.Ssh;

public sealed record SshConfigEntry(string Alias, string? HostName, int? Port, string? User, IReadOnlyList<string> IdentityFiles);

/// <summary>Hosts and links derived from an ssh_config, ready to import in one batch.</summary>
public sealed record SshConfigImport(IReadOnlyList<Host> Hosts, IReadOnlyList<HostLink> Links, IReadOnlyList<string> Warnings);

/// <summary>
/// Reads <c>~/.ssh/config</c>: <c>Host</c> blocks with HostName, Port, User and IdentityFile.
/// Wildcard patterns and <c>Match</c> blocks are skipped; <c>Include</c> is never followed
/// (a hostile config must not make us read other files).
/// </summary>
public static class SshConfigParser
{
    public static IReadOnlyList<SshConfigEntry> Parse(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length > ImportLimits.MaxSshConfigBytes)
        {
            throw new ImportFormatException("The SSH config file is too large.");
        }

        var entries = new List<SshConfigEntry>();
        List<string>? aliases = null;
        string? hostName = null, user = null;
        int? port = null;
        var identities = new List<string>();

        void Flush()
        {
            if (aliases is null)
            {
                return;
            }

            foreach (var alias in aliases)
            {
                if (entries.Count >= ImportLimits.MaxSshConfigHosts)
                {
                    throw new ImportFormatException("The SSH config has too many hosts.");
                }

                entries.Add(new SshConfigEntry(alias, hostName, port, user, [.. identities]));
            }

            aliases = null;
            hostName = user = null;
            port = null;
            identities.Clear();
        }

        var lineNumber = 0;
        foreach (var raw in TextDecoding.Decode(bytes).Split('\n'))
        {
            lineNumber++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            var (keyword, value) = Split(line);
            switch (keyword)
            {
                case "host":
                    Flush();
                    aliases = [.. value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                        .Select(Unquote)
                        .Where(a => a.Length is > 0 and <= 253 && a.IndexOfAny(['*', '?', '!']) < 0)];
                    break;
                case "match":
                    Flush(); // Match blocks are conditional; we do not evaluate them.
                    break;
                case "hostname" when aliases is not null:
                    hostName = Unquote(value);
                    break;
                case "user" when aliases is not null:
                    user = Unquote(value);
                    break;
                case "port" when aliases is not null:
                    port = int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is >= 1 and <= 65535
                        ? p
                        : throw new ImportFormatException($"Line {lineNumber}: invalid port.");
                    break;
                case "identityfile" when aliases is not null:
                    if (identities.Count < 16)
                    {
                        identities.Add(Unquote(value));
                    }

                    break;
                default:
                    break; // Include, ProxyJump, etc.: ignored.
            }
        }

        Flush();
        return entries;
    }

    /// <summary>
    /// Turns entries into hosts, linking each to already-imported keys whose file name matches its
    /// IdentityFile (e.g. "~/.ssh/id_ed25519" matches a key imported from "id_ed25519").
    /// </summary>
    public static SshConfigImport ToImport(IReadOnlyList<SshConfigEntry> entries, IReadOnlyDictionary<string, Guid> keyItemsByFileName)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(keyItemsByFileName);
        var hosts = new List<Host>();
        var links = new List<HostLink>();
        var warnings = new List<string>();
        foreach (var entry in entries)
        {
            var target = entry.HostName ?? entry.Alias;
            var isIp = IpEntry.TryParse(target, out var ip) && !ip.IsRange;
            var host = new Host
            {
                Id = Uuid.NewRandom(),
                Label = entry.Alias,
                Hostname = isIp ? null : target,
                Addresses = isIp ? [ip!] : [],
                DefaultPort = entry.Port,
            };
            hosts.Add(host);

            foreach (var identity in entry.IdentityFiles)
            {
                var name = Path.GetFileName(identity.Replace('\\', '/').Split('/')[^1]);
                if (keyItemsByFileName.TryGetValue(name, out var keyId))
                {
                    links.Add(new HostLink(keyId, host.Id) { Username = entry.User, Port = entry.Port, Role = "identity" });
                }
                else
                {
                    warnings.Add($"Host {entry.Alias}: key file \"{name}\" was not imported, so it was not linked.");
                }
            }
        }

        return new SshConfigImport(hosts, links, warnings);
    }

    private static (string Keyword, string Value) Split(string line)
    {
        var separator = line.IndexOfAny([' ', '\t', '=']);
        if (separator < 0)
        {
            return (line.ToLowerInvariant(), string.Empty);
        }

        var keyword = line[..separator].ToLowerInvariant();
        var value = line[separator..].TrimStart(' ', '\t', '=').Trim();
        return (keyword, value);
    }

    private static string Unquote(string value) =>
        value.Length >= 2 && value[0] == '"' && value[^1] == '"' ? value[1..^1] : value;
}
