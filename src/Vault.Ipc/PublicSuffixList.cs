using System.Globalization;

namespace Vault.Ipc;

/// <summary>
/// Public Suffix List (publicsuffix.org, MPL-2.0, embedded unmodified) and the standard algorithm:
/// exception rules win, otherwise the longest matching rule (with "*" wildcards), default "*".
/// Both the ICANN and PRIVATE sections are used, so e.g. two different <c>*.github.io</c> sites are
/// different sites.
/// </summary>
public sealed class PublicSuffixList
{
    public const string ResourceName = "Vault.Ipc.Resources.public_suffix_list.dat";

    private static readonly Lazy<PublicSuffixList> s_default = new(LoadEmbedded);
    private static readonly IdnMapping s_idn = new() { AllowUnassigned = false, UseStd3AsciiRules = true };

    private readonly HashSet<string> _rules = new(StringComparer.Ordinal);
    private readonly HashSet<string> _wildcards = new(StringComparer.Ordinal);
    private readonly HashSet<string> _exceptions = new(StringComparer.Ordinal);

    public PublicSuffixList(TextReader reader)
    {
        ArgumentNullException.ThrowIfNull(reader);
        while (reader.ReadLine() is { } raw)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            var rule = line.Split(' ', '\t')[0];
            if (rule.StartsWith('!'))
            {
                Add(_exceptions, rule[1..]);
            }
            else if (rule.StartsWith("*.", StringComparison.Ordinal))
            {
                Add(_wildcards, rule[2..]);
            }
            else
            {
                Add(_rules, rule);
            }
        }
    }

    public static PublicSuffixList Default => s_default.Value;

    public int RuleCount => _rules.Count + _wildcards.Count + _exceptions.Count;

    /// <summary>Lower-case ASCII (punycode) host without a trailing dot, or null if invalid.</summary>
    public static string? NormalizeHost(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        host = host.TrimEnd('.');
        if (host.Length is 0 or > 253)
        {
            return null;
        }

        try
        {
            var ascii = s_idn.GetAscii(host).ToLowerInvariant();
            return ascii.Split('.').All(l => l.Length is > 0 and <= 63) ? ascii : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>"login.example.co.uk" → "example.co.uk". Null if the host is itself a public suffix or invalid.</summary>
    public string? GetRegistrableDomain(string host)
    {
        var normalized = NormalizeHost(host);
        if (normalized is null)
        {
            return null;
        }

        var labels = normalized.Split('.');
        var suffixLabels = 1; // default rule "*"
        var exceptionFound = false;
        for (var i = 0; i < labels.Length && !exceptionFound; i++)
        {
            if (_exceptions.Contains(Join(labels, i)))
            {
                suffixLabels = labels.Length - i - 1;
                exceptionFound = true;
            }
        }

        if (!exceptionFound)
        {
            for (var i = 0; i < labels.Length; i++)
            {
                var candidate = Join(labels, i);
                if (_rules.Contains(candidate))
                {
                    suffixLabels = Math.Max(suffixLabels, labels.Length - i);
                }

                if (i + 1 < labels.Length && _wildcards.Contains(Join(labels, i + 1)))
                {
                    suffixLabels = Math.Max(suffixLabels, labels.Length - i);
                }
            }
        }

        return suffixLabels >= labels.Length ? null : Join(labels, labels.Length - suffixLabels - 1);
    }

    private static string Join(string[] labels, int start) => string.Join('.', labels, start, labels.Length - start);

    private static void Add(HashSet<string> set, string rule)
    {
        try
        {
            set.Add(s_idn.GetAscii(rule).ToLowerInvariant());
        }
        catch (ArgumentException)
        {
            // Skip rules .NET cannot convert; they cannot match a normalized host anyway.
        }
    }

    private static PublicSuffixList LoadEmbedded()
    {
        using var stream = typeof(PublicSuffixList).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("Embedded public suffix list is missing.");
        using var reader = new StreamReader(stream);
        return new PublicSuffixList(reader);
    }
}
