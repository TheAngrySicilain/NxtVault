using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

namespace Vault.Core.Model;

public enum IpKind
{
    V4 = 1,
    V6 = 2,
    CidrV4 = 3,
    CidrV6 = 4,
}

/// <summary>
/// One IP address or CIDR range in normalized form (PLAN.md §3.2). Parsing is deliberately strict:
/// IPv4 must be four plain decimal octets without leading zeros (so "10.1", "0x0A.0.0.1" and
/// "010.0.0.1" are rejected rather than silently reinterpreted), IPv6 zone ids are rejected, and
/// CIDR ranges must not have host bits set.
/// </summary>
public sealed record IpEntry
{
    private const int MaxInputLength = 64;

    private IpEntry(string value, IpKind kind, string? label)
    {
        Value = value;
        Kind = kind;
        Label = label;
    }

    /// <summary>Normalized text, e.g. "10.0.4.17", "2001:db8::5", "10.0.4.0/24".</summary>
    public string Value { get; }

    public IpKind Kind { get; }

    /// <summary>Optional label: "public", "private", "VPN", "bastion"...</summary>
    public string? Label { get; init; }

    public bool IsRange => Kind is IpKind.CidrV4 or IpKind.CidrV6;

    public static IpEntry Parse(string text, string? label = null) =>
        TryParse(text, out var entry, label) ? entry : throw new FormatException("Not a valid IP address or CIDR range.");

    public static bool TryParse(string? text, [NotNullWhen(true)] out IpEntry? entry, string? label = null)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxInputLength)
        {
            return false;
        }

        text = text.Trim();
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0)
        {
            if (!TryParseAddress(text, out var address))
            {
                return false;
            }

            entry = new IpEntry(address.ToString(), address.AddressFamily == AddressFamily.InterNetwork ? IpKind.V4 : IpKind.V6, label);
            return true;
        }

        var prefixText = text[(slash + 1)..];
        if (!TryParseAddress(text[..slash], out var baseAddress)
            || prefixText.Length is 0 or > 3
            || !prefixText.All(char.IsAsciiDigit)
            || (prefixText.Length > 1 && prefixText[0] == '0'))
        {
            return false;
        }

        var prefix = int.Parse(prefixText, System.Globalization.CultureInfo.InvariantCulture);
        var maxPrefix = baseAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix > maxPrefix)
        {
            return false;
        }

        if (HasHostBits(baseAddress, prefix))
        {
            return false; // e.g. "10.0.4.1/24": ambiguous, ask for "10.0.4.0/24"
        }

        var network = new IPNetwork(baseAddress, prefix);

        entry = new IpEntry(network.ToString(), baseAddress.AddressFamily == AddressFamily.InterNetwork ? IpKind.CidrV4 : IpKind.CidrV6, label);
        return true;
    }

    /// <summary>The single address (for V4/V6 entries).</summary>
    public IPAddress? Address => IsRange ? null : IPAddress.Parse(Value);

    /// <summary>The network (for CIDR entries).</summary>
    public IPNetwork? Network => IsRange ? IPNetwork.Parse(Value) : null;

    /// <summary>True if <paramref name="address"/> equals this address or lies inside this range.</summary>
    public bool Matches(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        address = Canonical(address);
        return IsRange ? Network!.Value.Contains(address) : Address!.Equals(address);
    }

    /// <summary>True if this entry lies entirely inside <paramref name="network"/>.</summary>
    public bool IsWithin(IPNetwork network)
    {
        if (!IsRange)
        {
            return network.Contains(Address!);
        }

        var mine = Network!.Value;
        return mine.BaseAddress.AddressFamily == network.BaseAddress.AddressFamily
            && mine.PrefixLength >= network.PrefixLength
            && network.Contains(mine.BaseAddress);
    }

    private static bool HasHostBits(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        for (var bit = prefix; bit < bytes.Length * 8; bit++)
        {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0)
            {
                return true;
            }
        }

        return false;
    }

    internal static IPAddress Canonical(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool TryParseAddress(string text, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        if (text.Contains('%', StringComparison.Ordinal) || text.Contains('[', StringComparison.Ordinal))
        {
            return false; // no zone ids, no bracketed forms
        }

        if (text.Contains(':', StringComparison.Ordinal))
        {
            if (!IPAddress.TryParse(text, out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            address = Canonical(v6);
            return true;
        }

        var parts = text.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        var bytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length is 0 or > 3 || !part.All(char.IsAsciiDigit) || (part.Length > 1 && part[0] == '0'))
            {
                return false;
            }

            var value = int.Parse(part, System.Globalization.CultureInfo.InvariantCulture);
            if (value > 255)
            {
                return false;
            }

            bytes[i] = (byte)value;
        }

        address = new IPAddress(bytes);
        return true;
    }
}
