using System.Text.Json.Serialization;

namespace Vault.Core.Model;

/// <summary>
/// Authoritative timestamps, stored inside the encrypted payload (CRYPTO_SPEC §6.2). The plaintext
/// columns in storage are copies for sorting only.
/// </summary>
public sealed record ItemMeta
{
    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset ModifiedAt { get; init; }

    public DateTimeOffset? DeletedAt { get; init; }

    public static ItemMeta New(DateTimeOffset now) => new() { CreatedAt = now, ModifiedAt = now };
}

public enum ServerProtocol
{
    Other = 0,
    Ssh = 1,
    Rdp = 2,
    Ftp = 3,
    Sftp = 4,
    Database = 5,
}

/// <summary>
/// Base for every item's decrypted contents. Everything in here is encrypted at rest; only the
/// item id and <see cref="ItemType"/> are stored in plaintext.
/// </summary>
public abstract record ItemPayload
{
    public ItemMeta Meta { get; init; } = ItemMeta.New(DateTimeOffset.UnixEpoch);

    public string Title { get; init; } = string.Empty;

    public string? Notes { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    [JsonIgnore]
    public abstract ItemType Type { get; }

    /// <summary>All IPs/ranges stored directly on the item (not via linked hosts).</summary>
    public virtual IEnumerable<IpEntry> GetDirectAddresses() => [];

    /// <summary>Text fields that free-text search looks at (never secrets).</summary>
    public virtual IEnumerable<string?> GetSearchableText() => [Title];
}

public sealed record WebLogin : ItemPayload
{
    public IReadOnlyList<string> Urls { get; init; } = [];

    public string? Username { get; init; }

    public string? Password { get; init; }

    public string? TotpSecret { get; init; }

    [JsonIgnore]
    public override ItemType Type => ItemType.WebLogin;

    public override IEnumerable<string?> GetSearchableText() => [Title, Username, .. Urls];
}

public sealed record ServerLogin : ItemPayload
{
    public string? Hostname { get; init; }

    public IReadOnlyList<IpEntry> IpAddresses { get; init; } = [];

    public int? Port { get; init; }

    public ServerProtocol Protocol { get; init; } = ServerProtocol.Ssh;

    public string? Username { get; init; }

    public string? Password { get; init; }

    public string? Environment { get; init; }

    [JsonIgnore]
    public override ItemType Type => ItemType.ServerLogin;

    public override IEnumerable<IpEntry> GetDirectAddresses() => IpAddresses;

    public override IEnumerable<string?> GetSearchableText() => [Title, Hostname, Username, Environment];
}

public sealed record SshKey : ItemPayload
{
    public string? PrivateKey { get; init; }

    public string? Passphrase { get; init; }

    public string? PublicKey { get; init; }

    /// <summary>"SHA256:..." computed from the public key (Phase 4 importer).</summary>
    public string? Fingerprint { get; init; }

    public string? KeyType { get; init; }

    public string? Username { get; init; }

    [JsonIgnore]
    public override ItemType Type => ItemType.SshKey;

    public override IEnumerable<string?> GetSearchableText() => [Title, Username, KeyType, Fingerprint];
}

public sealed record ApiKey : ItemPayload
{
    public string? Service { get; init; }

    public string? KeyId { get; init; }

    public string? Secret { get; init; }

    public string? EndpointUrl { get; init; }

    public string? Environment { get; init; }

    public IReadOnlyList<string> Scopes { get; init; } = [];

    public DateTimeOffset? ExpiresAt { get; init; }

    public IReadOnlyList<IpEntry> AllowedIps { get; init; } = [];

    [JsonIgnore]
    public override ItemType Type => ItemType.ApiKey;

    public override IEnumerable<IpEntry> GetDirectAddresses() => AllowedIps;

    public override IEnumerable<string?> GetSearchableText() => [Title, Service, KeyId, EndpointUrl, Environment];
}

public sealed record SecureNote : ItemPayload
{
    public string? Body { get; init; }

    [JsonIgnore]
    public override ItemType Type => ItemType.SecureNote;
}

public sealed record DatabaseCredential : ItemPayload
{
    public string? Engine { get; init; }

    public string? Host { get; init; }

    public IReadOnlyList<IpEntry> IpAddresses { get; init; } = [];

    public int? Port { get; init; }

    public string? Database { get; init; }

    public string? Username { get; init; }

    public string? Password { get; init; }

    public string? ConnectionString { get; init; }

    [JsonIgnore]
    public override ItemType Type => ItemType.DatabaseCredential;

    public override IEnumerable<IpEntry> GetDirectAddresses() => IpAddresses;

    public override IEnumerable<string?> GetSearchableText() => [Title, Engine, Host, Database, Username];
}

/// <summary>A decrypted item: plaintext id + payload.</summary>
public sealed record VaultItem(Guid Id, ItemPayload Payload)
{
    public ItemType Type => Payload.Type;
}

/// <summary>A server/host, linked many-to-many to items (PLAN.md §3.2). Encrypted at rest.</summary>
public sealed record Host
{
    public Guid Id { get; init; }

    public string Label { get; init; } = string.Empty;

    public string? Hostname { get; init; }

    public IReadOnlyList<IpEntry> Addresses { get; init; } = [];

    public int? DefaultPort { get; init; }

    public string? Environment { get; init; }

    public string? Notes { get; init; }
}

/// <summary>Per-link details for an item↔host link. Encrypted at rest.</summary>
public sealed record HostLink(Guid ItemId, Guid HostId)
{
    public int? Port { get; init; }

    public string? Username { get; init; }

    /// <summary>"jump host", "target", ...</summary>
    public string? Role { get; init; }
}
