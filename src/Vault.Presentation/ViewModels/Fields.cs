using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Vault.Core;
using Vault.Core.Model;

namespace Vault.Presentation.ViewModels;

public enum FieldKind
{
    Text,
    Secret,
    Multiline,
    SecretMultiline,
    Number,
    Choice,
    IpList,
    Lines,
    Date,
}

/// <summary>One editable field. Secret fields are masked in the view until revealed.</summary>
public sealed partial class FieldViewModel : ObservableObject
{
    [ObservableProperty]
    private string _value = string.Empty;

    [ObservableProperty]
    private bool _isRevealed;

    [ObservableProperty]
    private string? _error;

    public FieldViewModel(string key, string label, FieldKind kind, string? value = null, IReadOnlyList<string>? options = null, bool canGenerate = false)
    {
        Key = key;
        Label = label;
        Kind = kind;
        _value = value ?? string.Empty;
        Options = options ?? [];
        CanGenerate = canGenerate;
    }

    public string Key { get; }

    public string Label { get; }

    public FieldKind Kind { get; }

    public IReadOnlyList<string> Options { get; }

    public bool CanGenerate { get; }

    public bool IsSecret => Kind is FieldKind.Secret or FieldKind.SecretMultiline;

    public bool IsMultiline => Kind is FieldKind.Multiline or FieldKind.SecretMultiline or FieldKind.IpList or FieldKind.Lines;

    public string? Hint => Kind switch
    {
        FieldKind.IpList => "One per line: 10.0.4.17, 2001:db8::5 or 10.0.4.0/24, optionally followed by a label",
        FieldKind.Lines => "One per line",
        FieldKind.Date => "yyyy-mm-dd",
        FieldKind.Number => "1–65535",
        _ => null,
    };

    public override string ToString() => IsSecret ? $"{Label}: (hidden)" : $"{Label}: {Value}";
}

/// <summary>Maps item payloads to editable fields and back, validating every value.</summary>
public static class ItemFieldMapper
{
    public static string DisplayName(ItemType type) => type switch
    {
        ItemType.WebLogin => "Web login",
        ItemType.ServerLogin => "Server login",
        ItemType.SshKey => "SSH key",
        ItemType.ApiKey => "API key",
        ItemType.SecureNote => "Secure note",
        ItemType.DatabaseCredential => "Database credential",
        _ => "Item",
    };

    public static IReadOnlyList<FieldViewModel> ToFields(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var fields = new List<FieldViewModel> { new("title", "Title", FieldKind.Text, payload.Title) };
        switch (payload)
        {
            case WebLogin p:
                fields.Add(new("urls", "Websites", FieldKind.Lines, Lines(p.Urls)));
                fields.Add(new("username", "Username", FieldKind.Text, p.Username));
                fields.Add(new("password", "Password", FieldKind.Secret, p.Password, canGenerate: true));
                fields.Add(new("totp", "TOTP secret", FieldKind.Secret, p.TotpSecret));
                break;
            case ServerLogin p:
                fields.Add(new("hostname", "Hostname", FieldKind.Text, p.Hostname));
                fields.Add(new("ips", "IP addresses", FieldKind.IpList, IpLines(p.IpAddresses)));
                fields.Add(new("port", "Port", FieldKind.Number, Number(p.Port)));
                fields.Add(new("protocol", "Protocol", FieldKind.Choice, p.Protocol.ToString(), Enum.GetNames<ServerProtocol>()));
                fields.Add(new("username", "Username", FieldKind.Text, p.Username));
                fields.Add(new("password", "Password", FieldKind.Secret, p.Password, canGenerate: true));
                fields.Add(new("environment", "Environment", FieldKind.Choice, p.Environment, ["", "prod", "staging", "dev"]));
                break;
            case SshKey p:
                fields.Add(new("username", "Username", FieldKind.Text, p.Username));
                fields.Add(new("keytype", "Key type", FieldKind.Choice, p.KeyType, ["", "ed25519", "rsa", "ecdsa"]));
                fields.Add(new("privatekey", "Private key", FieldKind.SecretMultiline, p.PrivateKey));
                fields.Add(new("passphrase", "Passphrase", FieldKind.Secret, p.Passphrase, canGenerate: true));
                fields.Add(new("publickey", "Public key", FieldKind.Multiline, p.PublicKey));
                fields.Add(new("fingerprint", "Fingerprint", FieldKind.Text, p.Fingerprint));
                break;
            case ApiKey p:
                fields.Add(new("service", "Service", FieldKind.Text, p.Service));
                fields.Add(new("keyid", "Key ID", FieldKind.Text, p.KeyId));
                fields.Add(new("secret", "Secret", FieldKind.Secret, p.Secret, canGenerate: true));
                fields.Add(new("endpoint", "Endpoint URL", FieldKind.Text, p.EndpointUrl));
                fields.Add(new("environment", "Environment", FieldKind.Choice, p.Environment, ["", "prod", "staging", "dev"]));
                fields.Add(new("scopes", "Scopes", FieldKind.Lines, Lines(p.Scopes)));
                fields.Add(new("expires", "Expires", FieldKind.Date, p.ExpiresAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
                fields.Add(new("allowedips", "Allowed / source IPs", FieldKind.IpList, IpLines(p.AllowedIps)));
                break;
            case SecureNote p:
                fields.Add(new("body", "Note", FieldKind.SecretMultiline, p.Body));
                break;
            case DatabaseCredential p:
                fields.Add(new("engine", "Engine", FieldKind.Choice, p.Engine, ["", "postgres", "mysql", "mariadb", "sqlserver", "oracle", "mongodb", "redis", "other"]));
                fields.Add(new("host", "Host", FieldKind.Text, p.Host));
                fields.Add(new("ips", "IP addresses", FieldKind.IpList, IpLines(p.IpAddresses)));
                fields.Add(new("port", "Port", FieldKind.Number, Number(p.Port)));
                fields.Add(new("database", "Database", FieldKind.Text, p.Database));
                fields.Add(new("username", "Username", FieldKind.Text, p.Username));
                fields.Add(new("password", "Password", FieldKind.Secret, p.Password, canGenerate: true));
                fields.Add(new("connstr", "Connection string", FieldKind.Secret, p.ConnectionString));
                break;
            default:
                throw new ArgumentException("Unknown payload type.", nameof(payload));
        }

        if (payload is not SecureNote)
        {
            fields.Add(new("notes", "Notes", FieldKind.Multiline, payload.Notes));
        }

        fields.Add(new("tags", "Tags", FieldKind.Lines, Lines(payload.Tags)));
        return fields;
    }

    public static ItemPayload Empty(ItemType type) => type switch
    {
        ItemType.WebLogin => new WebLogin(),
        ItemType.ServerLogin => new ServerLogin(),
        ItemType.SshKey => new SshKey(),
        ItemType.ApiKey => new ApiKey(),
        ItemType.SecureNote => new SecureNote(),
        ItemType.DatabaseCredential => new DatabaseCredential(),
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    /// <summary>Builds a payload from fields. Sets <see cref="FieldViewModel.Error"/> and returns null if anything is invalid.</summary>
    public static ItemPayload? FromFields(ItemType type, IReadOnlyList<FieldViewModel> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var f = fields.ToDictionary(x => x.Key, StringComparer.Ordinal);
        foreach (var field in fields)
        {
            field.Error = null;
        }

        string? S(string key) => f.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v.Value) ? v.Value : null;
        string? T(string key) => S(key)?.Trim();
        IReadOnlyList<string> L(string key) => SplitLines(S(key));
        IReadOnlyList<IpEntry> Ips(string key) => ParseIps(f[key]);
        int? Port(string key) => ParsePort(f[key]);

        ItemPayload payload = type switch
        {
            ItemType.WebLogin => new WebLogin { Urls = L("urls"), Username = T("username"), Password = S("password"), TotpSecret = T("totp") },
            ItemType.ServerLogin => new ServerLogin
            {
                Hostname = T("hostname"),
                IpAddresses = Ips("ips"),
                Port = Port("port"),
                Protocol = Enum.TryParse<ServerProtocol>(S("protocol"), out var protocol) ? protocol : ServerProtocol.Other,
                Username = T("username"),
                Password = S("password"),
                Environment = T("environment"),
            },
            ItemType.SshKey => new SshKey { Username = T("username"), KeyType = T("keytype"), PrivateKey = S("privatekey"), Passphrase = S("passphrase"), PublicKey = T("publickey"), Fingerprint = T("fingerprint") },
            ItemType.ApiKey => new ApiKey
            {
                Service = T("service"),
                KeyId = T("keyid"),
                Secret = S("secret"),
                EndpointUrl = T("endpoint"),
                Environment = T("environment"),
                Scopes = L("scopes"),
                ExpiresAt = ParseDate(f["expires"]),
                AllowedIps = Ips("allowedips"),
            },
            ItemType.SecureNote => new SecureNote { Body = S("body") },
            ItemType.DatabaseCredential => new DatabaseCredential
            {
                Engine = T("engine"),
                Host = T("host"),
                IpAddresses = Ips("ips"),
                Port = Port("port"),
                Database = T("database"),
                Username = T("username"),
                Password = S("password"),
                ConnectionString = S("connstr"),
            },
            _ => throw new ArgumentOutOfRangeException(nameof(type)),
        };

        payload = payload with { Title = T("title") ?? string.Empty, Notes = S("notes"), Tags = L("tags") };
        if (payload.Title.Length == 0)
        {
            f["title"].Error = "A title is required.";
        }

        return fields.Any(x => x.Error is not null) ? null : payload;
    }

    public static IReadOnlyList<IpEntry> ParseIps(FieldViewModel field)
    {
        ArgumentNullException.ThrowIfNull(field);
        var entries = new List<IpEntry>();
        var lineNumber = 0;
        foreach (var line in SplitLines(field.Value))
        {
            lineNumber++;
            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (!IpEntry.TryParse(parts[0], out var entry, parts.Length > 1 ? parts[1] : null))
            {
                field.Error = $"Line {lineNumber.ToString(CultureInfo.InvariantCulture)} is not a valid IP address or range (use e.g. 10.0.4.17 or 10.0.4.0/24).";
                return [];
            }

            entries.Add(entry);
        }

        return entries;
    }

    public static string IpLines(IEnumerable<IpEntry> entries) =>
        string.Join(Environment.NewLine, entries.Select(e => e.Label is null ? e.Value : $"{e.Value} {e.Label}"));

    private static int? ParsePort(FieldViewModel field)
    {
        if (string.IsNullOrWhiteSpace(field.Value))
        {
            return null;
        }

        if (int.TryParse(field.Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535)
        {
            return port;
        }

        field.Error = "Port must be a number from 1 to 65535.";
        return null;
    }

    private static DateTimeOffset? ParseDate(FieldViewModel field)
    {
        if (string.IsNullOrWhiteSpace(field.Value))
        {
            return null;
        }

        if (DateTime.TryParseExact(field.Value.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
        {
            return new DateTimeOffset(date, TimeSpan.Zero);
        }

        field.Error = "Use the format yyyy-mm-dd.";
        return null;
    }

    private static string[] SplitLines(string? text) =>
        string.IsNullOrWhiteSpace(text)
            ? []
            : text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static string Lines(IEnumerable<string> values) => string.Join(Environment.NewLine, values);

    private static string? Number(int? value) => value?.ToString(CultureInfo.InvariantCulture);
}
