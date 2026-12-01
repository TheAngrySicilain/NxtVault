using System.Globalization;
using Microsoft.Data.Sqlite;
using Vault.Core;
using Vault.Core.Crypto;

namespace Vault.Storage;

/// <summary>An item row as stored: ciphertext plus plaintext sort/filter columns.</summary>
public sealed record StoredItem(EncryptedItem Item, DateTimeOffset CreatedAt, DateTimeOffset ModifiedAt, DateTimeOffset? DeletedAt);

/// <summary>
/// Low-level access to the vault file (PLAN.md §3.3). Holds ciphertext only: the only plaintext
/// columns are ids, item type, timestamps and the header's non-secret fields.
/// <para>
/// The file is treated as hostile on open: application id, schema version, schema objects
/// (no triggers/views/unknown tables), integrity and header shape are all checked before use.
/// Every write is a single transaction (journal_mode=DELETE, synchronous=FULL), so a crash leaves
/// either the old or the new state, never a mix.
/// </para>
/// </summary>
public sealed class VaultDatabase : IDisposable
{
    /// <summary>"NXTV" — identifies NxtVault files to SQLite tooling.</summary>
    public const int ApplicationId = 0x4E585456;

    public const int SchemaVersion = 1;

    private static readonly string[] s_expectedTables = ["vault_header", "items", "hosts", "item_hosts", "attachments"];

    private readonly SqliteConnection _connection;
    private bool _disposed;

    private VaultDatabase(SqliteConnection connection, string path)
    {
        _connection = connection;
        FilePath = path;
    }

    public string FilePath { get; }

    /// <summary>Creates a new vault file. Fails if the file already exists.</summary>
    public static VaultDatabase Create(string path, VaultHeader header)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(header);
        if (File.Exists(path))
        {
            throw new IOException("A file already exists at that path.");
        }

        var connection = OpenConnection(path, SqliteOpenMode.ReadWriteCreate);
        try
        {
            ApplyPragmas(connection);
            using (var tx = connection.BeginTransaction())
            {
                Execute(connection, tx, Schema.V1);
                Execute(connection, tx, $"PRAGMA application_id = {ApplicationId.ToString(CultureInfo.InvariantCulture)};");
                Execute(connection, tx, $"PRAGMA user_version = {SchemaVersion.ToString(CultureInfo.InvariantCulture)};");
                InsertHeader(connection, tx, header);
                tx.Commit();
            }

            return new VaultDatabase(connection, path);
        }
        catch
        {
            connection.Dispose();
            TryDelete(path);
            throw;
        }
    }

    /// <exception cref="VaultFormatException">Not a valid NxtVault file.</exception>
    public static VaultDatabase Open(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("Vault file not found.");
        }

        SqliteConnection? connection = null;
        try
        {
            connection = OpenConnection(path, SqliteOpenMode.ReadWrite);
            ApplyPragmas(connection);
            Validate(connection);
            var db = new VaultDatabase(connection, path);
            connection = null;
            return db;
        }
        catch (SqliteException ex)
        {
            throw new VaultFormatException("The file is not a valid NxtVault vault.", ex);
        }
        finally
        {
            connection?.Dispose();
        }
    }

    // ---------------- Header ----------------

    public VaultHeader ReadHeader()
    {
        using var cmd = Command("""
            SELECT vault_id, format_version, kdf_algo, kdf_m_kib, kdf_t, kdf_p, salt,
                   secret_key_required, wrapped_vault_key, created_at
            FROM vault_header
            """);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            throw new VaultFormatException("The vault header is missing.");
        }

        try
        {
            var kdf = new KdfParameters(
                (KdfAlgorithm)checked((byte)reader.GetInt64(2)),
                checked((uint)reader.GetInt64(3)),
                checked((uint)reader.GetInt64(4)),
                checked((uint)reader.GetInt64(5)),
                Blob(reader, 6));
            var header = new VaultHeader(
                GuidCodec.FromBlob(Blob(reader, 0)),
                checked((ushort)reader.GetInt64(1)),
                kdf,
                reader.GetInt64(7) switch
                {
                    0 => false,
                    1 => true,
                    _ => throw new VaultFormatException("The vault header is malformed."),
                },
                Blob(reader, 8),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(9)));

            if (reader.Read())
            {
                throw new VaultFormatException("The vault header is malformed.");
            }

            return header;
        }
        catch (Exception ex) when (ex is OverflowException or InvalidCastException or ArgumentException)
        {
            throw new VaultFormatException("The vault header is malformed.", ex);
        }
    }

    /// <summary>The Windows Hello enrolment, or null if none (CRYPTO_SPEC §7).</summary>
    public HelloEnrollment? ReadHelloEnrollment()
    {
        using var cmd = Command("SELECT wrapped_vault_key_hello FROM vault_header");
        var value = cmd.ExecuteScalar();
        return value switch
        {
            null or DBNull => null,
            byte[] bytes => HelloEnrollment.Decode(bytes),
            _ => throw new VaultFormatException("The Windows Hello enrolment is malformed."),
        };
    }

    /// <summary>Stores or (with null) removes the Windows Hello enrolment.</summary>
    public void WriteHelloEnrollment(HelloEnrollment? enrollment)
    {
        using var tx = _connection.BeginTransaction();
        WriteHelloEnrollment(tx, enrollment);
        tx.Commit();
    }

    private void WriteHelloEnrollment(SqliteTransaction tx, HelloEnrollment? enrollment)
    {
        using var cmd = Command("UPDATE vault_header SET wrapped_vault_key_hello = $hello WHERE singleton = 1", tx);
        cmd.Parameters.AddWithValue("$hello", enrollment is null ? DBNull.Value : enrollment.Encode());
        cmd.ExecuteNonQuery();
    }

    /// <summary>Replaces the header atomically (password change, re-key). Always removes any Hello enrolment.</summary>
    public void WriteHeader(VaultHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        using var tx = _connection.BeginTransaction();
        WriteHeader(tx, header);
        WriteHelloEnrollment(tx, null);
        tx.Commit();
    }

    // ---------------- Items ----------------

    public IReadOnlyList<StoredItem> ReadItems()
    {
        using var cmd = Command("SELECT id, type, encrypted_key, encrypted_payload, created_at, modified_at, deleted_at FROM items");
        using var reader = cmd.ExecuteReader();
        var items = new List<StoredItem>();
        while (reader.Read())
        {
            var type = reader.GetInt64(1);
            if (type is < 0 or > ushort.MaxValue)
            {
                throw new VaultFormatException("An item row is malformed.");
            }

            items.Add(new StoredItem(
                new EncryptedItem(GuidCodec.FromBlob(Blob(reader, 0)), (ItemType)type, Blob(reader, 2), Blob(reader, 3)),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(4)),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)),
                reader.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6))));
        }

        return items;
    }

    public void UpsertItem(StoredItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        using var tx = _connection.BeginTransaction();
        UpsertItem(tx, item);
        tx.Commit();
    }

    /// <summary>Permanently deletes an item and its host links.</summary>
    public void DeleteItem(Guid itemId)
    {
        using var tx = _connection.BeginTransaction();
        using (var cmd = Command("DELETE FROM items WHERE id = $id", tx))
        {
            cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(itemId));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    // ---------------- Hosts ----------------

    public IReadOnlyList<(EncryptedHost Host, DateTimeOffset ModifiedAt)> ReadHosts()
    {
        using var cmd = Command("SELECT id, encrypted_payload, modified_at FROM hosts");
        using var reader = cmd.ExecuteReader();
        var hosts = new List<(EncryptedHost, DateTimeOffset)>();
        while (reader.Read())
        {
            hosts.Add((new EncryptedHost(GuidCodec.FromBlob(Blob(reader, 0)), Blob(reader, 1)), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(2))));
        }

        return hosts;
    }

    public void UpsertHost(EncryptedHost host, DateTimeOffset modifiedAt)
    {
        ArgumentNullException.ThrowIfNull(host);
        using var tx = _connection.BeginTransaction();
        UpsertHost(tx, host, modifiedAt);
        tx.Commit();
    }

    /// <summary>Deletes a host and its links to items.</summary>
    public void DeleteHost(Guid hostId)
    {
        using var tx = _connection.BeginTransaction();
        using (var cmd = Command("DELETE FROM hosts WHERE id = $id", tx))
        {
            cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(hostId));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    // ---------------- Links ----------------

    public IReadOnlyList<EncryptedHostLink> ReadLinks()
    {
        using var cmd = Command("SELECT item_id, host_id, encrypted_link_payload FROM item_hosts");
        using var reader = cmd.ExecuteReader();
        var links = new List<EncryptedHostLink>();
        while (reader.Read())
        {
            links.Add(new EncryptedHostLink(GuidCodec.FromBlob(Blob(reader, 0)), GuidCodec.FromBlob(Blob(reader, 1)), Blob(reader, 2)));
        }

        return links;
    }

    public void UpsertLink(EncryptedHostLink link)
    {
        ArgumentNullException.ThrowIfNull(link);
        using var tx = _connection.BeginTransaction();
        UpsertLink(tx, link);
        tx.Commit();
    }

    public void DeleteLink(Guid itemId, Guid hostId)
    {
        using var tx = _connection.BeginTransaction();
        using (var cmd = Command("DELETE FROM item_hosts WHERE item_id = $item AND host_id = $host", tx))
        {
            cmd.Parameters.AddWithValue("$item", GuidCodec.ToBlob(itemId));
            cmd.Parameters.AddWithValue("$host", GuidCodec.ToBlob(hostId));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    // ---------------- Bulk ----------------

    /// <summary>Writes a re-keyed vault (new header, item keys, hosts, links) in one transaction.</summary>
    public void ApplyRekey(VaultHeader header, IReadOnlyList<StoredItem> items, IReadOnlyList<(EncryptedHost Host, DateTimeOffset ModifiedAt)> hosts, IReadOnlyList<EncryptedHostLink> links)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(links);

        using var tx = _connection.BeginTransaction();
        WriteHeader(tx, header);
        WriteHelloEnrollment(tx, null); // the old enrolment wraps the old Vault Key
        foreach (var item in items)
        {
            UpsertItem(tx, item);
        }

        foreach (var (host, modifiedAt) in hosts)
        {
            UpsertHost(tx, host, modifiedAt);
        }

        foreach (var link in links)
        {
            UpsertLink(tx, link);
        }

        tx.Commit();
    }

    /// <summary>Writes many items, hosts and links in one transaction (imports: all or nothing).</summary>
    public void ApplyBatch(IReadOnlyList<StoredItem> items, IReadOnlyList<(EncryptedHost Host, DateTimeOffset ModifiedAt)> hosts, IReadOnlyList<EncryptedHostLink> links)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(links);
        using var tx = _connection.BeginTransaction();
        foreach (var item in items)
        {
            UpsertItem(tx, item);
        }

        foreach (var (host, modifiedAt) in hosts)
        {
            UpsertHost(tx, host, modifiedAt);
        }

        foreach (var link in links)
        {
            UpsertLink(tx, link);
        }

        tx.Commit();
    }

    // ---------------- Backups ----------------

    /// <summary>
    /// Writes a consistent snapshot to <paramref name="backupDirectory"/> (temp file, flush to disk,
    /// then rename) and keeps only the newest <paramref name="keep"/>. Backups contain the same
    /// ciphertext as the vault, so they are encrypted too.
    /// </summary>
    public string CreateBackup(string backupDirectory, int keep = 10)
    {
        ArgumentException.ThrowIfNullOrEmpty(backupDirectory);
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        Directory.CreateDirectory(backupDirectory);

        var baseName = Path.GetFileNameWithoutExtension(FilePath);
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);
        string finalPath;
        var counter = 0;
        do
        {
            var suffix = counter == 0 ? string.Empty : "-" + counter.ToString(CultureInfo.InvariantCulture);
            finalPath = Path.Combine(backupDirectory, $"{baseName}.{stamp}{suffix}{BackupExtension}");
            counter++;
        }
        while (File.Exists(finalPath));

        var tempPath = finalPath + ".tmp";
        try
        {
            using (var destination = OpenConnection(tempPath, SqliteOpenMode.ReadWriteCreate))
            {
                _connection.BackupDatabase(destination);
            }

            using (var stream = new FileStream(tempPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempPath, finalPath);
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        PruneBackups(backupDirectory, baseName, keep);
        return finalPath;
    }

    public const string BackupExtension = ".nxtbak";

    public static IReadOnlyList<string> ListBackups(string backupDirectory, string vaultPath)
    {
        if (!Directory.Exists(backupDirectory))
        {
            return [];
        }

        var baseName = Path.GetFileNameWithoutExtension(vaultPath);
        return [.. Directory.EnumerateFiles(backupDirectory, $"{baseName}.*{BackupExtension}").Order(StringComparer.Ordinal)];
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _connection.Dispose();
    }

    // ---------------- Internals ----------------

    private static SqliteConnection OpenConnection(string path, SqliteOpenMode mode)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = mode,
            Pooling = false, // release the file handle on dispose
            ForeignKeys = true,
        };
        var connection = new SqliteConnection(builder.ToString());
        connection.Open();
        return connection;
    }

    private static void ApplyPragmas(SqliteConnection connection)
    {
        // trusted_schema=OFF: schema objects cannot invoke functions with side effects (hostile files).
        // secure_delete=ON: deleted ciphertext is overwritten, not left in free pages.
        // locking_mode=EXCLUSIVE: no other process can read or write the file while it is open.
        Execute(connection, null, """
            PRAGMA trusted_schema = OFF;
            PRAGMA cell_size_check = ON;
            PRAGMA secure_delete = ON;
            PRAGMA journal_mode = DELETE;
            PRAGMA synchronous = FULL;
            PRAGMA temp_store = MEMORY;
            PRAGMA foreign_keys = ON;
            PRAGMA locking_mode = EXCLUSIVE;
            """);
    }

    private static void Validate(SqliteConnection connection)
    {
        if (ScalarInt(connection, "PRAGMA application_id") != ApplicationId)
        {
            throw new VaultFormatException("The file is not a NxtVault vault.");
        }

        var version = ScalarInt(connection, "PRAGMA user_version");
        if (version != SchemaVersion)
        {
            throw new VaultFormatException("Unsupported vault schema version.");
        }

        using (var check = connection.CreateCommand())
        {
            check.CommandText = "PRAGMA quick_check";
            var result = check.ExecuteScalar() as string;
            if (!string.Equals(result, "ok", StringComparison.Ordinal))
            {
                throw new VaultFormatException("The vault file is corrupt.");
            }
        }

        // Only the expected tables (and SQLite's own autoindexes) may exist: no triggers, views or extras.
        using (var schema = connection.CreateCommand())
        {
            schema.CommandText = "SELECT type, name FROM sqlite_schema";
            using var reader = schema.ExecuteReader();
            var tables = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read())
            {
                var type = reader.GetString(0);
                var name = reader.GetString(1);
                var allowed = (type == "table" && s_expectedTables.Contains(name, StringComparer.Ordinal))
                    || (type == "index" && name.StartsWith("sqlite_autoindex_", StringComparison.Ordinal));
                if (!allowed)
                {
                    throw new VaultFormatException("The vault file contains unexpected schema objects.");
                }

                if (type == "table")
                {
                    tables.Add(name);
                }
            }

            if (tables.Count != s_expectedTables.Length)
            {
                throw new VaultFormatException("The vault file is missing tables.");
            }
        }

        if (ScalarInt(connection, "SELECT count(*) FROM vault_header") != 1)
        {
            throw new VaultFormatException("The vault header is malformed.");
        }
    }

    private static void InsertHeader(SqliteConnection connection, SqliteTransaction tx, VaultHeader header)
    {
        using var cmd = connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO vault_header (singleton, vault_id, format_version, kdf_algo, kdf_m_kib, kdf_t, kdf_p,
                                      salt, secret_key_required, wrapped_vault_key, created_at)
            VALUES (1, $id, $version, $algo, $m, $t, $p, $salt, $sk, $wrapped, $created)
            """;
        BindHeader(cmd, header);
        cmd.ExecuteNonQuery();
    }

    private void WriteHeader(SqliteTransaction tx, VaultHeader header)
    {
        using var cmd = Command("""
            UPDATE vault_header SET vault_id = $id, format_version = $version, kdf_algo = $algo, kdf_m_kib = $m,
                kdf_t = $t, kdf_p = $p, salt = $salt, secret_key_required = $sk, wrapped_vault_key = $wrapped,
                created_at = $created
            WHERE singleton = 1
            """, tx);
        BindHeader(cmd, header);
        if (cmd.ExecuteNonQuery() != 1)
        {
            throw new VaultFormatException("The vault header is malformed.");
        }
    }

    private static void BindHeader(SqliteCommand cmd, VaultHeader header)
    {
        cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(header.VaultId));
        cmd.Parameters.AddWithValue("$version", (long)header.FormatVersion);
        cmd.Parameters.AddWithValue("$algo", (long)header.Kdf.Algorithm);
        cmd.Parameters.AddWithValue("$m", (long)header.Kdf.MemoryKiB);
        cmd.Parameters.AddWithValue("$t", (long)header.Kdf.Iterations);
        cmd.Parameters.AddWithValue("$p", (long)header.Kdf.Parallelism);
        cmd.Parameters.AddWithValue("$salt", header.Kdf.Salt.ToArray());
        cmd.Parameters.AddWithValue("$sk", header.SecretKeyRequired ? 1L : 0L);
        cmd.Parameters.AddWithValue("$wrapped", header.WrappedVaultKey.ToArray());
        cmd.Parameters.AddWithValue("$created", header.CreatedAt.ToUnixTimeMilliseconds());
    }

    private void UpsertItem(SqliteTransaction tx, StoredItem stored)
    {
        using var cmd = Command("""
            INSERT INTO items (id, type, encrypted_key, encrypted_payload, created_at, modified_at, deleted_at)
            VALUES ($id, $type, $key, $payload, $created, $modified, $deleted)
            ON CONFLICT (id) DO UPDATE SET type = excluded.type, encrypted_key = excluded.encrypted_key,
                encrypted_payload = excluded.encrypted_payload, created_at = excluded.created_at,
                modified_at = excluded.modified_at, deleted_at = excluded.deleted_at
            """, tx);
        cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(stored.Item.Id));
        cmd.Parameters.AddWithValue("$type", (long)stored.Item.Type);
        cmd.Parameters.AddWithValue("$key", stored.Item.EncryptedKey.ToArray());
        cmd.Parameters.AddWithValue("$payload", stored.Item.EncryptedPayload.ToArray());
        cmd.Parameters.AddWithValue("$created", stored.CreatedAt.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$modified", stored.ModifiedAt.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$deleted", stored.DeletedAt is { } d ? d.ToUnixTimeMilliseconds() : DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    private void UpsertHost(SqliteTransaction tx, EncryptedHost host, DateTimeOffset modifiedAt)
    {
        using var cmd = Command("""
            INSERT INTO hosts (id, encrypted_payload, modified_at) VALUES ($id, $payload, $modified)
            ON CONFLICT (id) DO UPDATE SET encrypted_payload = excluded.encrypted_payload, modified_at = excluded.modified_at
            """, tx);
        cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(host.Id));
        cmd.Parameters.AddWithValue("$payload", host.EncryptedPayload.ToArray());
        cmd.Parameters.AddWithValue("$modified", modifiedAt.ToUnixTimeMilliseconds());
        cmd.ExecuteNonQuery();
    }

    private void UpsertLink(SqliteTransaction tx, EncryptedHostLink link)
    {
        using var cmd = Command("""
            INSERT INTO item_hosts (item_id, host_id, encrypted_link_payload) VALUES ($item, $host, $payload)
            ON CONFLICT (item_id, host_id) DO UPDATE SET encrypted_link_payload = excluded.encrypted_link_payload
            """, tx);
        cmd.Parameters.AddWithValue("$item", GuidCodec.ToBlob(link.ItemId));
        cmd.Parameters.AddWithValue("$host", GuidCodec.ToBlob(link.HostId));
        cmd.Parameters.AddWithValue("$payload", link.EncryptedPayload.ToArray());
        cmd.ExecuteNonQuery();
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA2100", Justification = "Callers pass only compile-time constant SQL; every value is bound as a parameter.")]
    private SqliteCommand Command(string sql, SqliteTransaction? tx = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA2100", Justification = "Callers pass only compile-time constant SQL; every value is bound as a parameter.")]
    private static void Execute(SqliteConnection connection, SqliteTransaction? tx, string sql)
    {
        using var cmd = connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA2100", Justification = "Callers pass only compile-time constant SQL; every value is bound as a parameter.")]
    private static long ScalarInt(SqliteConnection connection, string sql)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    private static byte[] Blob(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal) || reader.GetFieldType(ordinal) != typeof(byte[]))
        {
            throw new VaultFormatException("A vault record is malformed.");
        }

        return (byte[])reader.GetValue(ordinal);
    }

    private static void PruneBackups(string directory, string baseName, int keep)
    {
        var backups = Directory.EnumerateFiles(directory, $"{baseName}.*{BackupExtension}")
            .Order(StringComparer.Ordinal)
            .ToList();
        foreach (var old in backups.Take(Math.Max(0, backups.Count - keep)))
        {
            TryDelete(old);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

internal static class Schema
{
    public const string V1 = """
        CREATE TABLE vault_header (
            singleton           INTEGER PRIMARY KEY CHECK (singleton = 1),
            vault_id            BLOB    NOT NULL CHECK (length(vault_id) = 16),
            format_version      INTEGER NOT NULL,
            kdf_algo            INTEGER NOT NULL,
            kdf_m_kib           INTEGER NOT NULL,
            kdf_t               INTEGER NOT NULL,
            kdf_p               INTEGER NOT NULL,
            salt                BLOB    NOT NULL,
            secret_key_required INTEGER NOT NULL CHECK (secret_key_required IN (0, 1)),
            wrapped_vault_key   BLOB    NOT NULL,
            wrapped_vault_key_hello BLOB NULL,
            created_at          INTEGER NOT NULL
        );
        CREATE TABLE items (
            id                BLOB    PRIMARY KEY CHECK (length(id) = 16),
            type              INTEGER NOT NULL,
            encrypted_key     BLOB    NOT NULL,
            encrypted_payload BLOB    NOT NULL,
            created_at        INTEGER NOT NULL,
            modified_at       INTEGER NOT NULL,
            deleted_at        INTEGER NULL
        ) WITHOUT ROWID;
        CREATE TABLE hosts (
            id                BLOB    PRIMARY KEY CHECK (length(id) = 16),
            encrypted_payload BLOB    NOT NULL,
            modified_at       INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE item_hosts (
            item_id                BLOB NOT NULL REFERENCES items (id) ON DELETE CASCADE,
            host_id                BLOB NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
            encrypted_link_payload BLOB NOT NULL,
            PRIMARY KEY (item_id, host_id)
        ) WITHOUT ROWID;
        CREATE TABLE attachments (
            id             BLOB PRIMARY KEY CHECK (length(id) = 16),
            item_id        BLOB NOT NULL REFERENCES items (id) ON DELETE CASCADE,
            encrypted_key  BLOB NOT NULL,
            encrypted_blob BLOB NOT NULL
        ) WITHOUT ROWID;
        """;
}

internal static class GuidCodec
{
    public static byte[] ToBlob(Guid id)
    {
        var bytes = new byte[16];
        id.TryWriteBytes(bytes, bigEndian: true, out _);
        return bytes;
    }

    public static Guid FromBlob(byte[] blob) =>
        blob.Length == 16 ? new Guid(blob, bigEndian: true) : throw new VaultFormatException("A vault record id is malformed.");
}
