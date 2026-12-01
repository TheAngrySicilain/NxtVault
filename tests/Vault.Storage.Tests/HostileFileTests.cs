using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Vault.Core;

namespace Vault.Storage.Tests;

/// <summary>The vault file is attacker-controlled input (CLAUDE.md rule 8).</summary>
public class HostileFileTests : StorageTestBase
{
    [Fact]
    public void Random_bytes_are_rejected()
    {
        File.WriteAllBytes(VaultPath, RandomNumberGenerator.GetBytes(8192));
        FluentActions.Invoking(() => VaultDatabase.Open(VaultPath)).Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Empty_file_is_rejected()
    {
        File.WriteAllBytes(VaultPath, []);
        FluentActions.Invoking(() => VaultDatabase.Open(VaultPath)).Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Foreign_sqlite_database_is_rejected()
    {
        Raw(VaultPath, "CREATE TABLE t (x INTEGER)");
        FluentActions.Invoking(() => VaultDatabase.Open(VaultPath)).Should().Throw<VaultFormatException>();
    }

    [Theory]
    [InlineData("CREATE TRIGGER evil AFTER INSERT ON items BEGIN DELETE FROM hosts; END")]
    [InlineData("CREATE VIEW v AS SELECT * FROM items")]
    [InlineData("CREATE TABLE extra (x)")]
    [InlineData("CREATE INDEX idx_items_type ON items (type)")]
    [InlineData("DROP TABLE attachments")]
    public void Unexpected_schema_objects_are_rejected(string sql)
    {
        CreateStore().Dispose();
        Raw(VaultPath, sql);
        FluentActions.Invoking(() => VaultDatabase.Open(VaultPath)).Should().Throw<VaultFormatException>();
    }

    [Theory]
    [InlineData("PRAGMA user_version = 2")]
    [InlineData("PRAGMA user_version = 0")]
    [InlineData("PRAGMA application_id = 1")]
    [InlineData("DELETE FROM vault_header")]
    public void Wrong_version_id_or_missing_header_is_rejected(string sql)
    {
        CreateStore().Dispose();
        Raw(VaultPath, sql);
        FluentActions.Invoking(() => VaultDatabase.Open(VaultPath)).Should().Throw<VaultFormatException>();
    }

    [Theory]
    [InlineData("UPDATE vault_header SET salt = x'00'")]
    [InlineData("UPDATE vault_header SET kdf_algo = 7")]
    [InlineData("UPDATE vault_header SET kdf_m_kib = -1")]
    [InlineData("UPDATE vault_header SET format_version = 70000")]
    [InlineData("UPDATE vault_header SET wrapped_vault_key = 'text not blob'")]
    public void Malformed_header_values_are_rejected(string sql)
    {
        CreateStore().Dispose();
        Raw(VaultPath, sql);

        using var pw = Password();
        FluentActions.Invoking(() => VaultStore.Open(VaultPath, pw)).Should().Throw<VaultException>();
    }

    [Fact]
    public void Malformed_item_row_is_rejected()
    {
        using (var store = CreateStore())
        {
            store.AddItem(new Core.Model.SecureNote { Title = "x" });
        }

        Raw(VaultPath, "UPDATE items SET encrypted_payload = 'not a blob'");

        using var pw = Password();
        FluentActions.Invoking(() => VaultStore.Open(VaultPath, pw)).Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Truncated_file_is_rejected()
    {
        using (var store = CreateStore())
        {
            for (var i = 0; i < 50; i++)
            {
                store.AddItem(new Core.Model.SecureNote { Title = "x", Body = new string('y', 500) });
            }
        }

        var bytes = File.ReadAllBytes(VaultPath);
        File.WriteAllBytes(VaultPath, bytes[..(bytes.Length / 2)]);

        using var pw = Password();
        FluentActions.Invoking(() => VaultStore.Open(VaultPath, pw)).Should().Throw<VaultException>();
    }

    [Fact]
    public void Missing_file_is_reported()
    {
        FluentActions.Invoking(() => VaultDatabase.Open(Path.Combine(Dir, "nope.nxtvault"))).Should().Throw<FileNotFoundException>();
    }

    private static void Raw(string path, string sql)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        connection.Open();
        using var cmd = connection.CreateCommand();
#pragma warning disable CA2100 // test-only SQL
        cmd.CommandText = sql;
#pragma warning restore CA2100
        cmd.ExecuteNonQuery();
    }
}

public class BackupTests : StorageTestBase
{
    [Fact]
    public void Keeps_only_the_newest_ten_and_each_backup_opens()
    {
        var backupDir = Path.Combine(Dir, "backups");
        using (var store = CreateStore())
        {
            for (var i = 0; i < 12; i++)
            {
                store.AddItem(new Core.Model.SecureNote { Title = $"note {i}" });
                store.CreateBackup(backupDir);
            }
        }

        var backups = VaultDatabase.ListBackups(backupDir, VaultPath);
        backups.Should().HaveCount(10);
        Directory.EnumerateFiles(backupDir, "*.tmp").Should().BeEmpty();

        using var newest = OpenStore(backups[^1]);
        newest.Items.Should().HaveCount(12);
        using var oldest = OpenStore(backups[0]);
        oldest.Items.Should().HaveCount(3);
    }
}
