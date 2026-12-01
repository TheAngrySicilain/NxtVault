using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Search;

namespace Vault.Storage;

/// <summary>Why a stored record could not be used. Never contains vault contents.</summary>
public enum RecordProblem
{
    /// <summary>The record failed authentication (tampered, swapped or corrupt).</summary>
    AuthenticationFailed = 1,

    /// <summary>The record decrypted but its contents are invalid.</summary>
    InvalidContents = 2,

    /// <summary>Plaintext timestamp columns disagree with the authenticated ones (possible tampering).</summary>
    MetadataMismatch = 3,

    /// <summary>A link refers to an item or host that does not exist or failed to load.</summary>
    DanglingLink = 4,
}

public sealed record RecordIssue(Guid RecordId, RecordProblem Problem);

/// <summary>
/// An open, unlocked vault: the encrypted file, the key session and the in-memory search index.
/// All crypto happens in Vault.Core; this class only orchestrates. <see cref="Lock"/> wipes keys,
/// clears every decrypted value and closes the file.
/// </summary>
public sealed class VaultStore : IDisposable
{
    private readonly VaultDatabase _db;
    private readonly TimeProvider _time;
    private readonly Dictionary<Guid, StoredItem> _stored = [];
    private readonly Dictionary<Guid, VaultItem> _items = [];
    private readonly Dictionary<Guid, Host> _hosts = [];
    private readonly Dictionary<(Guid ItemId, Guid HostId), HostLink> _links = [];
    private readonly List<RecordIssue> _issues = [];
    private VaultSession _session;

    private VaultStore(VaultDatabase db, VaultHeader header, VaultSession session, TimeProvider time)
    {
        _db = db;
        Header = header;
        _session = session;
        _time = time;
    }

    public VaultHeader Header { get; private set; }

    public VaultIndex Index { get; } = new();

    public bool IsLocked => _session.IsLocked;

    /// <summary>Records that could not be loaded or look tampered with. Shown to the user, never silently dropped.</summary>
    public IReadOnlyList<RecordIssue> Issues => _issues;

    /// <summary>Non-deleted items.</summary>
    public IReadOnlyList<VaultItem> Items => [.. _items.Values.Where(i => i.Payload.Meta.DeletedAt is null)];

    public IReadOnlyList<VaultItem> TrashedItems => [.. _items.Values.Where(i => i.Payload.Meta.DeletedAt is not null)];

    public IReadOnlyList<Host> Hosts => [.. _hosts.Values];

    // ---------------- Open / create ----------------

    /// <summary>Creates a vault file. The result's SecretKey (if requested) must be shown once and stored by the caller.</summary>
    public static (VaultStore Store, SecretBuffer? SecretKey) Create(string path, SecretBuffer password, VaultCreationOptions options, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(options);

        VaultCreationResult? created = VaultCrypto.Create(password, options);
        try
        {
            var db = VaultDatabase.Create(path, created.Header);
            var result = (new VaultStore(db, created.Header, created.Session, time ?? TimeProvider.System), created.SecretKey);
            created = null; // ownership of session and Secret Key transferred to the caller
            return result;
        }
        finally
        {
            created?.Dispose();
        }
    }

    /// <exception cref="VaultAuthenticationException">Wrong password / Secret Key, or tampered header.</exception>
    /// <exception cref="VaultFormatException">Not a valid vault file.</exception>
    public static VaultStore Open(string path, SecretBuffer password, SecretBuffer? secretKey = null, TimeProvider? time = null)
    {
        var db = VaultDatabase.Open(path);
        VaultSession? session = null;
        try
        {
            var header = db.ReadHeader();
            session = VaultCrypto.Unlock(header, password, secretKey);
            var store = new VaultStore(db, header, session, time ?? TimeProvider.System);
            session = null;
            store.LoadAll();
            return store;
        }
        catch
        {
            session?.Dispose();
            db.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Unlocks with Windows Hello (CRYPTO_SPEC §7). The caller obtained <paramref name="signature"/>
    /// by having Hello sign <c>ReadHelloEnrollment(path).Challenge</c>.
    /// </summary>
    /// <exception cref="HelloExpiredException">Enrolment too old; the enrolment is removed.</exception>
    public static VaultStore OpenWithHello(string path, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret, TimeSpan maxAge, TimeProvider? time = null)
    {
        time ??= TimeProvider.System;
        var db = VaultDatabase.Open(path);
        VaultSession? session = null;
        try
        {
            var header = db.ReadHeader();
            var enrollment = db.ReadHelloEnrollment() ?? throw new HelloExpiredException("Windows Hello is not set up for this vault.");
            try
            {
                session = HelloUnlock.Unlock(header, enrollment, signature, sessionSecret, time.GetUtcNow(), maxAge);
            }
            catch (HelloExpiredException)
            {
                db.WriteHelloEnrollment(null);
                throw;
            }

            var store = new VaultStore(db, header, session, time);
            session = null;
            store.LoadAll();
            return store;
        }
        catch
        {
            session?.Dispose();
            db.Dispose();
            throw;
        }
    }

    /// <summary>The Hello enrolment (challenge to sign), or null if Hello is not set up.</summary>
    public static HelloEnrollment? ReadHelloEnrollment(string path)
    {
        using var db = VaultDatabase.Open(path);
        return db.ReadHelloEnrollment();
    }

    /// <summary>Stores a fresh Hello enrolment for the open vault (after a master-password unlock).</summary>
    public void EnrollHello(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret)
    {
        RequireUnlocked();
        var enrollment = HelloUnlock.Enroll(_session, Header, challenge, signature, sessionSecret, _time.GetUtcNow());
        _db.WriteHelloEnrollment(enrollment);
    }

    public void RemoveHello()
    {
        RequireUnlocked();
        _db.WriteHelloEnrollment(null);
    }

    /// <summary>The open vault's Hello enrolment (non-secret), or null.</summary>
    public HelloEnrollment? ReadOwnHelloEnrollment() => _db.ReadHelloEnrollment();

    public string FilePath => _db.FilePath;

    /// <summary>Reads only the plaintext header (e.g. to know whether a Secret Key is required) without unlocking.</summary>
    public static VaultHeader ReadHeader(string path)
    {
        using var db = VaultDatabase.Open(path);
        return db.ReadHeader();
    }

    // ---------------- Items ----------------

    public VaultItem? GetItem(Guid id) => _items.GetValueOrDefault(id);

    public VaultItem AddItem(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var now = Now();
        var item = new VaultItem(Uuid.NewRandom(), payload with { Meta = new ItemMeta { CreatedAt = now, ModifiedAt = now } });
        SaveItem(item, existing: null);
        return item;
    }

    /// <summary>Replaces an item's contents. The type cannot change; created/deleted timestamps are preserved.</summary>
    public VaultItem UpdateItem(Guid id, ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var current = RequireItem(id);
        if (current.Type != payload.Type)
        {
            throw new ArgumentException("An item's type cannot be changed.", nameof(payload));
        }

        var item = new VaultItem(id, payload with { Meta = current.Payload.Meta with { ModifiedAt = Now() } });
        SaveItem(item, _stored[id]);
        return item;
    }

    /// <summary>Moves an item to the trash (soft delete, recorded in the authenticated payload).</summary>
    public void TrashItem(Guid id)
    {
        var current = RequireItem(id);
        var now = Now();
        SaveItem(new VaultItem(id, current.Payload with { Meta = current.Payload.Meta with { DeletedAt = now, ModifiedAt = now } }), _stored[id]);
    }

    public void RestoreItem(Guid id)
    {
        var current = RequireItem(id);
        SaveItem(new VaultItem(id, current.Payload with { Meta = current.Payload.Meta with { DeletedAt = null, ModifiedAt = Now() } }), _stored[id]);
    }

    /// <summary>Permanently deletes an item and its host links (secure_delete overwrites the old pages).</summary>
    public void PurgeItem(Guid id)
    {
        RequireItem(id);
        _db.DeleteItem(id);
        _items.Remove(id);
        _stored.Remove(id);
        foreach (var key in _links.Keys.Where(k => k.ItemId == id).ToList())
        {
            _links.Remove(key);
        }

        Index.RemoveItem(id);
    }

    // ---------------- Hosts and links ----------------

    public Host? GetHost(Guid id) => _hosts.GetValueOrDefault(id);

    public Host SaveHost(Host host)
    {
        ArgumentNullException.ThrowIfNull(host);
        RequireUnlocked();
        var saved = host.Id == Guid.Empty ? host with { Id = Uuid.NewRandom() } : host;

        using var plaintext = PayloadSerializer.SerializeHost(saved);
        var encrypted = _session.EncryptHost(saved.Id, plaintext.ReadOnlySpan);
        _db.UpsertHost(encrypted, Now());
        _hosts[saved.Id] = saved;
        Index.Upsert(saved);
        return saved;
    }

    public void DeleteHost(Guid hostId)
    {
        RequireUnlocked();
        _db.DeleteHost(hostId);
        _hosts.Remove(hostId);
        foreach (var key in _links.Keys.Where(k => k.HostId == hostId).ToList())
        {
            _links.Remove(key);
        }

        Index.RemoveHost(hostId);
    }

    public HostLink SaveLink(HostLink link)
    {
        ArgumentNullException.ThrowIfNull(link);
        RequireItem(link.ItemId);
        if (!_hosts.ContainsKey(link.HostId))
        {
            throw new ArgumentException("Unknown host.", nameof(link));
        }

        using var plaintext = PayloadSerializer.SerializeLink(link);
        _db.UpsertLink(_session.EncryptLink(link.ItemId, link.HostId, plaintext.ReadOnlySpan));
        _links[(link.ItemId, link.HostId)] = link;
        Index.Link(link.ItemId, link.HostId);
        return link;
    }

    public void DeleteLink(Guid itemId, Guid hostId)
    {
        RequireUnlocked();
        _db.DeleteLink(itemId, hostId);
        _links.Remove((itemId, hostId));
        Index.Unlink(itemId, hostId);
    }

    public IReadOnlyList<HostLink> LinksForItem(Guid itemId) => [.. _links.Values.Where(l => l.ItemId == itemId)];

    public IReadOnlyList<HostLink> LinksForHost(Guid hostId) => [.. _links.Values.Where(l => l.HostId == hostId)];

    // ---------------- Key management ----------------

    public void ChangePassword(SecretBuffer currentPassword, SecretBuffer newPassword, SecretBuffer? secretKey = null, KdfParameters? newKdf = null)
    {
        RequireUnlocked();
        var header = VaultCrypto.ChangePassword(_session, Header, currentPassword, newPassword, secretKey, newKdf);
        _db.WriteHeader(header);
        Header = header;
    }

    /// <summary>Rotates the Vault Key and rewrites every key wrap, host and link in one transaction.</summary>
    public void Rekey(SecretBuffer password, SecretBuffer? secretKey = null)
    {
        RequireUnlocked();
        if (_issues.Any(i => i.Problem is RecordProblem.AuthenticationFailed or RecordProblem.InvalidContents))
        {
            throw new InvalidOperationException("Resolve records that failed to load before re-keying.");
        }

        var stored = _stored.Values.ToList();
        var hostRows = _db.ReadHosts();
        var links = _db.ReadLinks();
        var result = VaultCrypto.Rekey(_session, Header, password, secretKey, [.. stored.Select(s => s.Item)], [.. hostRows.Select(h => h.Host)], links);
        try
        {
            var newStored = stored.Zip(result.Items, (old, item) => old with { Item = item }).ToList();
            var newHosts = hostRows.Zip(result.Hosts, (old, host) => (host, old.ModifiedAt)).ToList();
            _db.ApplyRekey(result.Header, newStored, newHosts, result.Links);
        }
        catch
        {
            result.Dispose();
            throw;
        }

        var old = _session;
        _session = result.Session;
        old.Dispose();
        Header = result.Header;
        foreach (var s in stored.Zip(result.Items))
        {
            _stored[s.First.Item.Id] = s.First with { Item = s.Second };
        }
    }

    public string CreateBackup(string backupDirectory, int keep = 10) => _db.CreateBackup(backupDirectory, keep);

    // ---------------- Import / export ----------------

    /// <summary>Re-checks the master password (and Secret Key) without changing anything.</summary>
    public bool VerifyPassword(SecretBuffer password, SecretBuffer? secretKey = null)
    {
        RequireUnlocked();
        return VaultCrypto.VerifyPassword(_session, Header, password, secretKey);
    }

    /// <summary>
    /// Imports in one transaction: new items, updates to existing items (merges), hosts and links.
    /// New items and hosts must carry fresh random ids. Nothing is written if anything fails.
    /// </summary>
    public void ImportBatch(IReadOnlyList<VaultItem> newItems, IReadOnlyList<VaultItem> updatedItems, IReadOnlyList<Host> hosts, IReadOnlyList<HostLink> links)
    {
        ArgumentNullException.ThrowIfNull(newItems);
        ArgumentNullException.ThrowIfNull(updatedItems);
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(links);
        RequireUnlocked();

        var now = Now();
        var rows = new List<StoredItem>();
        var prepared = new List<VaultItem>();
        var batchIds = new HashSet<Guid>();
        foreach (var item in newItems)
        {
            if (item.Id == Guid.Empty || _items.ContainsKey(item.Id) || !batchIds.Add(item.Id))
            {
                throw new ArgumentException("Imported items need new, unique ids.", nameof(newItems));
            }

            var withMeta = item with { Payload = item.Payload with { Meta = new ItemMeta { CreatedAt = now, ModifiedAt = now } } };
            using var plaintext = PayloadSerializer.Serialize(withMeta.Payload);
            rows.Add(new StoredItem(_session.EncryptItem(item.Id, item.Type, plaintext.ReadOnlySpan), now, now, null));
            prepared.Add(withMeta);
        }

        foreach (var item in updatedItems)
        {
            if (!batchIds.Add(item.Id))
            {
                throw new ArgumentException("An item appears more than once in the import.", nameof(updatedItems));
            }

            var current = RequireItem(item.Id);
            if (current.Type != item.Type)
            {
                throw new ArgumentException("An item's type cannot be changed.", nameof(updatedItems));
            }

            var meta = current.Payload.Meta with { ModifiedAt = now };
            var withMeta = item with { Payload = item.Payload with { Meta = meta } };
            using var plaintext = PayloadSerializer.Serialize(withMeta.Payload);
            rows.Add(new StoredItem(_session.UpdateItem(_stored[item.Id].Item, plaintext.ReadOnlySpan), meta.CreatedAt, meta.ModifiedAt, meta.DeletedAt));
            prepared.Add(withMeta);
        }

        var hostRows = new List<(EncryptedHost, DateTimeOffset)>();
        var batchHostIds = new HashSet<Guid>();
        foreach (var host in hosts)
        {
            if (host.Id == Guid.Empty || _hosts.ContainsKey(host.Id) || !batchHostIds.Add(host.Id))
            {
                throw new ArgumentException("Imported hosts need new, unique ids.", nameof(hosts));
            }

            using var plaintext = PayloadSerializer.SerializeHost(host);
            hostRows.Add((_session.EncryptHost(host.Id, plaintext.ReadOnlySpan), now));
        }

        var knownItems = _items.Keys.Concat(newItems.Select(i => i.Id)).ToHashSet();
        var knownHosts = _hosts.Keys.Concat(hosts.Select(h => h.Id)).ToHashSet();
        var linkRows = new List<EncryptedHostLink>();
        foreach (var link in links)
        {
            if (!knownItems.Contains(link.ItemId) || !knownHosts.Contains(link.HostId))
            {
                throw new ArgumentException("A link refers to an unknown item or host.", nameof(links));
            }

            using var plaintext = PayloadSerializer.SerializeLink(link);
            linkRows.Add(_session.EncryptLink(link.ItemId, link.HostId, plaintext.ReadOnlySpan));
        }

        _db.ApplyBatch(rows, hostRows, linkRows);

        foreach (var (item, row) in prepared.Zip(rows))
        {
            _items[item.Id] = item;
            _stored[item.Id] = row;
            Index.Upsert(item);
        }

        foreach (var host in hosts)
        {
            _hosts[host.Id] = host;
            Index.Upsert(host);
        }

        foreach (var link in links)
        {
            _links[(link.ItemId, link.HostId)] = link;
            Index.Link(link.ItemId, link.HostId);
        }
    }

    /// <summary>All non-trashed items, hosts and links (decrypted) for export or import into another vault.</summary>
    public (IReadOnlyList<VaultItem> Items, IReadOnlyList<Host> Hosts, IReadOnlyList<HostLink> Links) Snapshot()
    {
        RequireUnlocked();
        return (Items, Hosts, [.. _links.Values.Where(l => _items.TryGetValue(l.ItemId, out var i) && i.Payload.Meta.DeletedAt is null)]);
    }

    /// <summary>
    /// Encrypted export (PLAN.md §5.4): a new, independent vault file at <paramref name="path"/>
    /// protected only by <paramref name="exportPassword"/> (no Secret Key), containing every
    /// non-trashed item, host and link. Uses exactly the same format and crypto as a vault.
    /// </summary>
    public void ExportEncrypted(string path, SecretBuffer exportPassword, KdfParameters? kdf = null)
    {
        RequireUnlocked();
        var (items, hosts, links) = Snapshot();
        var (export, secretKey) = Create(path, exportPassword, new VaultCreationOptions { Kdf = kdf, UseSecretKey = false }, _time);
        using (export)
        {
            secretKey?.Dispose();
            export.ImportBatch([.. items.Select(i => i with { Payload = i.Payload with { Meta = new ItemMeta() } })], [], hosts, links);
        }
    }

    // ---------------- Lock ----------------

    /// <summary>Wipes keys, drops all decrypted data and closes the file.</summary>
    public void Lock() => Dispose();

    public void Dispose()
    {
        _session.Dispose();
        Index.Clear();
        _items.Clear();
        _hosts.Clear();
        _links.Clear();
        _stored.Clear();
        _db.Dispose();
    }

    // ---------------- Internals ----------------

    private void LoadAll()
    {
        foreach (var row in _db.ReadItems())
        {
            var id = row.Item.Id;
            try
            {
                using var plaintext = _session.DecryptItem(row.Item);
                var payload = PayloadSerializer.Deserialize(row.Item.Type, plaintext.ReadOnlySpan);
                if (payload.Type != row.Item.Type)
                {
                    _issues.Add(new RecordIssue(id, RecordProblem.InvalidContents));
                    continue;
                }

                var item = new VaultItem(id, payload);
                _items[id] = item;
                _stored[id] = row;
                Index.Upsert(item);
                if (!MetaMatches(payload.Meta, row))
                {
                    _issues.Add(new RecordIssue(id, RecordProblem.MetadataMismatch));
                }
            }
            catch (VaultAuthenticationException)
            {
                _issues.Add(new RecordIssue(id, RecordProblem.AuthenticationFailed));
            }
            catch (VaultFormatException)
            {
                _issues.Add(new RecordIssue(id, RecordProblem.InvalidContents));
            }
        }

        foreach (var (encrypted, _) in _db.ReadHosts())
        {
            try
            {
                using var plaintext = _session.DecryptHost(encrypted);
                var host = PayloadSerializer.DeserializeHost(plaintext.ReadOnlySpan) with { Id = encrypted.Id };
                _hosts[host.Id] = host;
                Index.Upsert(host);
            }
            catch (VaultAuthenticationException)
            {
                _issues.Add(new RecordIssue(encrypted.Id, RecordProblem.AuthenticationFailed));
            }
            catch (VaultFormatException)
            {
                _issues.Add(new RecordIssue(encrypted.Id, RecordProblem.InvalidContents));
            }
        }

        foreach (var encrypted in _db.ReadLinks())
        {
            try
            {
                using var plaintext = _session.DecryptLink(encrypted);
                var link = PayloadSerializer.DeserializeLink(plaintext.ReadOnlySpan) with { ItemId = encrypted.ItemId, HostId = encrypted.HostId };
                if (!_items.ContainsKey(link.ItemId) || !_hosts.ContainsKey(link.HostId))
                {
                    _issues.Add(new RecordIssue(link.ItemId, RecordProblem.DanglingLink));
                    continue;
                }

                _links[(link.ItemId, link.HostId)] = link;
                Index.Link(link.ItemId, link.HostId);
            }
            catch (VaultAuthenticationException)
            {
                _issues.Add(new RecordIssue(encrypted.ItemId, RecordProblem.AuthenticationFailed));
            }
            catch (VaultFormatException)
            {
                _issues.Add(new RecordIssue(encrypted.ItemId, RecordProblem.InvalidContents));
            }
        }
    }

    private void SaveItem(VaultItem item, StoredItem? existing)
    {
        RequireUnlocked();
        using var plaintext = PayloadSerializer.Serialize(item.Payload);
        var encrypted = existing is null
            ? _session.EncryptItem(item.Id, item.Type, plaintext.ReadOnlySpan)
            : _session.UpdateItem(existing.Item, plaintext.ReadOnlySpan);

        var meta = item.Payload.Meta;
        var stored = new StoredItem(encrypted, meta.CreatedAt, meta.ModifiedAt, meta.DeletedAt);
        _db.UpsertItem(stored);
        _stored[item.Id] = stored;
        _items[item.Id] = item;
        Index.Upsert(item);
    }

    private VaultItem RequireItem(Guid id)
    {
        RequireUnlocked();
        return _items.GetValueOrDefault(id) ?? throw new KeyNotFoundException("No item with that id.");
    }

    private void RequireUnlocked()
    {
        if (_session.IsLocked)
        {
            throw new ObjectDisposedException(nameof(VaultStore), "The vault is locked.");
        }
    }

    /// <summary>Current time truncated to milliseconds, the precision of the plaintext columns.</summary>
    private DateTimeOffset Now() => DateTimeOffset.FromUnixTimeMilliseconds(_time.GetUtcNow().ToUnixTimeMilliseconds());

    private static bool MetaMatches(ItemMeta meta, StoredItem row) =>
        meta.CreatedAt.ToUnixTimeMilliseconds() == row.CreatedAt.ToUnixTimeMilliseconds()
        && meta.ModifiedAt.ToUnixTimeMilliseconds() == row.ModifiedAt.ToUnixTimeMilliseconds()
        && meta.DeletedAt?.ToUnixTimeMilliseconds() == row.DeletedAt?.ToUnixTimeMilliseconds();
}
