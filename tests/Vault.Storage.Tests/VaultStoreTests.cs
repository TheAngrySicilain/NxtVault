using System.Text;
using Microsoft.Data.Sqlite;
using Vault.Core;
using Vault.Core.Model;

namespace Vault.Storage.Tests;

public class VaultStoreTests : StorageTestBase
{
    // Fake fixture values. Each must never appear in the raw file in any common encoding.
    private static readonly string[] s_sensitive =
    [
        "Fake-P@ssw0rd-Web-123",
        "fake.user@example.test",
        "https://login.example.test",
        "FAKE-TOTP-JBSWY3DPEHPK3PXP",
        "prod-db-01",
        "db01.internal.example.test",
        "10.0.4.17",
        "10.0.4.0/24",
        "2001:db8::5",
        "203.0.113.0/24",
        "Fake-Root-Password-456",
        "FAKE-OPENSSH-PRIVATE-KEY-MATERIAL",
        "fake-ssh-passphrase",
        "sk_test_FAKE_api_secret",
        "Secret meeting notes",
        "jump-host-role",
        "My Bank Login",
    ];

    [Fact]
    public void Raw_database_and_backups_contain_no_plaintext_secrets_hostnames_or_ips()
    {
        string backupDir = Path.Combine(Dir, "backups");
        using (var store = CreateStore())
        {
            Populate(store);
            store.CreateBackup(backupDir);
        }

        var files = Directory.EnumerateFiles(Dir, "*", SearchOption.AllDirectories).ToList();
        files.Should().Contain(VaultPath).And.Contain(f => f.EndsWith(VaultDatabase.BackupExtension, StringComparison.Ordinal));
        files.Should().NotContain(f => f.EndsWith("-journal", StringComparison.Ordinal) || f.EndsWith("-wal", StringComparison.Ordinal));

        foreach (var file in files)
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var secret in s_sensitive)
            {
                foreach (var encoding in new Encoding[] { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode })
                {
                    foreach (var variant in new[] { secret, secret.ToUpperInvariant(), secret.ToLowerInvariant() })
                    {
                        bytes.AsSpan().IndexOf(encoding.GetBytes(variant)).Should().Be(-1, $"'{variant}' ({encoding.WebName}) must not appear in {Path.GetFileName(file)}");
                    }
                }
            }
        }
    }

    [Fact]
    public void Everything_survives_close_and_reopen()
    {
        Guid webId, serverId, hostId;
        using (var store = CreateStore())
        {
            (webId, serverId, hostId) = Populate(store);
        }

        using var reopened = OpenStore();

        reopened.Issues.Should().BeEmpty();
        reopened.Items.Should().HaveCount(6);
        var web = (WebLogin)reopened.GetItem(webId)!.Payload;
        web.Password.Should().Be("Fake-P@ssw0rd-Web-123");
        web.Urls.Should().Equal("https://login.example.test");
        reopened.GetHost(hostId)!.Addresses.Select(a => a.Value).Should().Equal("10.0.4.17", "2001:db8::5");
        reopened.LinksForHost(hostId).Should().HaveCount(2);
        reopened.LinksForItem(serverId).Single().Role.Should().Be("jump-host-role");
        reopened.Index.Search("10.0.4.0/24").Should().HaveCount(3);
        // server login + DB credential directly, SSH key through its linked host
        reopened.Index.Search("db01.internal").Should().HaveCount(3);
    }

    [Fact]
    public void Wrong_password_and_header_tampering_are_rejected()
    {
        CreateStore().Dispose();

        using (var wrong = Password("not the password"))
        {
            FluentActions.Invoking(() => VaultStore.Open(VaultPath, wrong)).Should().Throw<VaultAuthenticationException>();
        }

        ExecuteRaw("UPDATE vault_header SET kdf_t = kdf_t + 1");
        FluentActions.Invoking(() => OpenStore()).Should().Throw<VaultAuthenticationException>();

        ExecuteRaw("UPDATE vault_header SET kdf_m_kib = 8, kdf_t = 1");
        FluentActions.Invoking(() => OpenStore()).Should().Throw<VaultFormatException>("downgraded KDF params are refused");
    }

    [Fact]
    public void Update_trash_restore_purge()
    {
        using (var store = CreateStore())
        {
            var item = store.AddItem(new WebLogin { Title = "v1", Password = "a" });
            var created = item.Payload.Meta.CreatedAt;

            var updated = store.UpdateItem(item.Id, new WebLogin { Title = "v2", Password = "b" });
            updated.Payload.Meta.CreatedAt.Should().Be(created);
            FluentActions.Invoking(() => store.UpdateItem(item.Id, new SecureNote { Title = "x" })).Should().Throw<ArgumentException>();

            store.TrashItem(item.Id);
            store.Items.Should().BeEmpty();
            store.TrashedItems.Should().ContainSingle();

            store.RestoreItem(item.Id);
            store.Items.Should().ContainSingle();

            var gone = store.AddItem(new SecureNote { Title = "gone" });
            store.PurgeItem(gone.Id);
        }

        using var reopened = OpenStore();
        reopened.Items.Should().ContainSingle().Which.Payload.Title.Should().Be("v2");
        reopened.Issues.Should().BeEmpty();
    }

    [Fact]
    public void Tampered_rows_are_reported_and_do_not_load()
    {
        Guid a, b;
        using (var store = CreateStore())
        {
            a = store.AddItem(new WebLogin { Title = "alice" }).Id;
            b = store.AddItem(new WebLogin { Title = "bob" }).Id;
        }

        // Swap the encrypted payloads of two rows directly in the file.
        var payloadA = ReadPayload(a);
        var payloadB = ReadPayload(b);
        ExecuteRaw("UPDATE items SET encrypted_payload = $p WHERE id = $id", ("$p", payloadB), ("$id", GuidCodec.ToBlob(a)));
        ExecuteRaw("UPDATE items SET encrypted_payload = $p WHERE id = $id", ("$p", payloadA), ("$id", GuidCodec.ToBlob(b)));

        using var reopened = OpenStore();

        reopened.Items.Should().BeEmpty();
        reopened.Issues.Should().BeEquivalentTo([new RecordIssue(a, RecordProblem.AuthenticationFailed), new RecordIssue(b, RecordProblem.AuthenticationFailed)]);
    }

    [Fact]
    public void Changing_plaintext_type_column_fails_authentication()
    {
        Guid id;
        using (var store = CreateStore())
        {
            id = store.AddItem(new WebLogin { Title = "x" }).Id;
        }

        ExecuteRaw("UPDATE items SET type = 5");

        using var reopened = OpenStore();
        reopened.Issues.Should().Equal(new RecordIssue(id, RecordProblem.AuthenticationFailed));
    }

    [Fact]
    public void Editing_plaintext_deleted_at_is_detected_and_ignored()
    {
        Guid id;
        using (var store = CreateStore())
        {
            id = store.AddItem(new WebLogin { Title = "visible" }).Id;
        }

        ExecuteRaw("UPDATE items SET deleted_at = 1");

        using var reopened = OpenStore();
        reopened.Items.Should().ContainSingle("the authenticated payload, not the column, decides deletion");
        reopened.Issues.Should().Equal(new RecordIssue(id, RecordProblem.MetadataMismatch));
    }

    [Fact]
    public void Change_password_persists()
    {
        using (var store = CreateStore())
        {
            store.AddItem(new SecureNote { Title = "n", Body = "b" });
            using var current = Password();
            using var next = Password("brand new fake password");
            store.ChangePassword(current, next);
        }

        FluentActions.Invoking(() => OpenStore()).Should().Throw<VaultAuthenticationException>();
        using var pw = Password("brand new fake password");
        using var reopened = VaultStore.Open(VaultPath, pw);
        reopened.Items.Should().ContainSingle();
    }

    [Fact]
    public void Rekey_persists_and_everything_still_opens()
    {
        byte[] oldWrapped;
        using (var store = CreateStore())
        {
            Populate(store);
            oldWrapped = store.Header.WrappedVaultKey.ToArray();
            using var pw = Password();
            store.Rekey(pw);
            store.AddItem(new SecureNote { Title = "after rekey" });
        }

        using var reopened = OpenStore();
        reopened.Issues.Should().BeEmpty();
        reopened.Items.Should().HaveCount(7);
        reopened.Hosts.Should().ContainSingle();
        reopened.Header.WrappedVaultKey.ToArray().Should().NotEqual(oldWrapped);
    }

    [Fact]
    public void Lock_clears_decrypted_data()
    {
        var store = CreateStore();
        var item = store.AddItem(new WebLogin { Title = "x", Password = "y" });

        store.Lock();

        store.IsLocked.Should().BeTrue();
        store.Index.ItemCount.Should().Be(0);
        store.GetItem(item.Id).Should().BeNull();
        FluentActions.Invoking(() => store.AddItem(new SecureNote())).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void Secret_key_vault_needs_the_key()
    {
        using var pw = Password();
        var (store, key) = VaultStore.Create(VaultPath, pw, new VaultCreationOptions { Kdf = FastKdf(), UseSecretKey = true });
        store.Dispose();

        VaultStore.ReadHeader(VaultPath).SecretKeyRequired.Should().BeTrue();
        FluentActions.Invoking(() => VaultStore.Open(VaultPath, pw)).Should().Throw<SecretKeyRequiredException>();
        using (key)
        using (var reopened = VaultStore.Open(VaultPath, pw, key))
        {
            reopened.IsLocked.Should().BeFalse();
        }
    }

    [Fact]
    public void File_is_locked_while_open()
    {
        using var store = CreateStore();
        store.AddItem(new SecureNote { Title = "x" });

        FluentActions.Invoking(() => OpenStore()).Should().Throw<Exception>();
    }

    [Fact]
    public void Create_refuses_to_overwrite()
    {
        File.WriteAllText(VaultPath, "existing");
        FluentActions.Invoking(() => CreateStore()).Should().Throw<IOException>();
        File.ReadAllText(VaultPath).Should().Be("existing");
    }

    private static (Guid Web, Guid Server, Guid Host) Populate(VaultStore store)
    {
        var web = store.AddItem(new WebLogin
        {
            Title = "My Bank Login",
            Urls = ["https://login.example.test"],
            Username = "fake.user@example.test",
            Password = "Fake-P@ssw0rd-Web-123",
            TotpSecret = "FAKE-TOTP-JBSWY3DPEHPK3PXP",
        });
        var server = store.AddItem(new ServerLogin
        {
            Title = "prod-db-01",
            Hostname = "db01.internal.example.test",
            IpAddresses = [IpEntry.Parse("10.0.4.17"), IpEntry.Parse("2001:db8::5")],
            Port = 22,
            Username = "root",
            Password = "Fake-Root-Password-456",
        });
        var key = store.AddItem(new SshKey { Title = "deploy key", PrivateKey = "FAKE-OPENSSH-PRIVATE-KEY-MATERIAL", Passphrase = "fake-ssh-passphrase" });
        store.AddItem(new ApiKey { Title = "payments", Secret = "sk_test_FAKE_api_secret", AllowedIps = [IpEntry.Parse("203.0.113.0/24")] });
        store.AddItem(new SecureNote { Title = "notes", Body = "Secret meeting notes" });
        store.AddItem(new DatabaseCredential { Title = "pg", Host = "db01.internal.example.test", IpAddresses = [IpEntry.Parse("10.0.4.0/24")], Password = "Fake-Root-Password-456" });

        var host = store.SaveHost(new Host { Label = "prod-db-01", Hostname = "db01.internal.example.test", Addresses = [IpEntry.Parse("10.0.4.17"), IpEntry.Parse("2001:db8::5")] });
        store.SaveLink(new HostLink(server.Id, host.Id) { Role = "jump-host-role", Port = 22 });
        store.SaveLink(new HostLink(key.Id, host.Id) { Username = "deploy" });
        return (web.Id, server.Id, host.Id);
    }

    private byte[] ReadPayload(Guid id)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = VaultPath, Pooling = false }.ToString());
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT encrypted_payload FROM items WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", GuidCodec.ToBlob(id));
        return (byte[])cmd.ExecuteScalar()!;
    }

    private void ExecuteRaw(string sql, params (string Name, object Value)[] parameters)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = VaultPath, Pooling = false }.ToString());
        connection.Open();
        using var cmd = connection.CreateCommand();
#pragma warning disable CA2100 // test-only SQL
        cmd.CommandText = sql;
#pragma warning restore CA2100
        foreach (var (name, value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        cmd.ExecuteNonQuery();
    }
}
