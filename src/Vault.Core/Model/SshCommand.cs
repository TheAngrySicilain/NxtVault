using System.Globalization;

namespace Vault.Core.Model;

/// <summary>
/// Builds a "copy SSH command" string such as <c>ssh deploy@10.0.4.17 -p 2222</c>. Every part is
/// validated against a strict allow-list so a crafted username or hostname can never smuggle shell
/// syntax or ssh options (e.g. <c>-oProxyCommand=...</c>) into the copied command.
/// </summary>
public static class SshCommand
{
    private const int MaxPart = 253;

    /// <returns>The command, or null if any part is unsafe or missing.</returns>
    public static string? Build(string? user, string? hostOrIp, int? port)
    {
        if (string.IsNullOrWhiteSpace(hostOrIp))
        {
            return null;
        }

        var host = hostOrIp.Trim();
        if (!IsSafeHost(host))
        {
            return null;
        }

        string target;
        if (string.IsNullOrWhiteSpace(user))
        {
            target = host;
        }
        else
        {
            user = user.Trim();
            if (!IsSafeUser(user))
            {
                return null;
            }

            target = user + "@" + host;
        }

        if (port is null or 22)
        {
            return "ssh " + target;
        }

        return port is >= 1 and <= 65535
            ? "ssh " + target + " -p " + port.Value.ToString(CultureInfo.InvariantCulture)
            : null;
    }

    private static bool IsSafeUser(string user) =>
        user.Length is > 0 and <= 64
        && user[0] != '-'
        && user.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    private static bool IsSafeHost(string host)
    {
        if (IpEntry.TryParse(host, out var ip))
        {
            return !ip.IsRange;
        }

        if (host.Length > MaxPart || host[0] is '-' or '.')
        {
            return false;
        }

        return host.Split('.').All(label =>
            label.Length is > 0 and <= 63
            && label[0] != '-'
            && label[^1] != '-'
            && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
    }
}
