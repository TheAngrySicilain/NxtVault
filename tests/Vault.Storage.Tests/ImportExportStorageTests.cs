using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;

namespace Vault.Storage.Tests;

public class ImportExportStorageTests : StorageTestBase
{
    [Fact]
    public void Import_batch_is_all_or_nothing()
    {
        using (var store = CreateStore())
        {
            var good = new VaultItem(Uuid.NewRandom(), new WebLogin { Title = "good" });
            var danglingLink = new HostLink(good.Id, Uuid.NewRandom());

            FluentActions.Invoking(() => store.ImportBatch([good], [], [], [danglingLink])).Should().Throw<ArgumentException>();
            store.Items.Should().BeEmpty();

            var duplicateId = new VaultItem(good.Id, new WebLogin { Title = "dup" });
            FluentActions.Invoking(() => store.ImportBatch([good, duplicateId], [], [], [])).Should().Throw<ArgumentException>();
        }

        using var reopened = OpenStore();
        reopened.Items.Should().BeEmpty("a failed batch writes nothing");
    }

    [Fact]
    public void Import_batch_adds_updates_hosts_and_links_together()
    {
        Guid existingId;
        using (var store = CreateStore())
        {
            existingId = store.AddItem(new WebLogin { Title = "old", Password = "a" }).Id;
            var key = new VaultItem(Uuid.NewRandom(), new SshKey { Title = "k" });
            var host = new Host { Id = Uuid.NewRandom(), Label = "h", Addresses = [IpEntry.Parse("10.0.4.17")] };

            store.ImportBatch(
                [key],
                [new VaultItem(existingId, new WebLogin { Title = "old", Password = "b" })],
                [host],
                [new HostLink(key.Id, host.Id) { Username = "deploy" }]);
        }

        using var reopened = OpenStore();
        reopened.Issues.Should().BeEmpty();
        reopened.Items.Should().HaveCount(2);
        ((WebLogin)reopened.GetItem(existingId)!.Payload).Password.Should().Be("b");
        reopened.Hosts.Should().ContainSingle();
        reopened.Index.Search("10.0.4.17").Should().ContainSingle();
    }

    [Fact]
    public void Encrypted_export_is_an_independent_vault_with_its_own_password()
    {
        var exportPath = Path.Combine(Dir, "export.nxtvault");
        using (var store = CreateStore(secretKey: true))
        {
            var key = store.AddItem(new SshKey { Title = "deploy", PrivateKey = "FAKE-KEY" });
            store.AddItem(new WebLogin { Title = "trashed" });
            store.TrashItem(store.Items.Single(i => i.Payload.Title == "trashed").Id);
            var host = store.SaveHost(new Host { Label = "prod", Addresses = [IpEntry.Parse("10.0.4.17")] });
            store.SaveLink(new HostLink(key.Id, host.Id));

            using var exportPw = Password("separate export passphrase!");
            store.ExportEncrypted(exportPath, exportPw, FastKdf());
        }

        VaultStore.ReadHeader(exportPath).SecretKeyRequired.Should().BeFalse("exports are portable: export password only");
        using (var masterPw = Password())
        {
            FluentActions.Invoking(() => VaultStore.Open(exportPath, masterPw)).Should().Throw<VaultAuthenticationException>();
        }

        using var pw = Password("separate export passphrase!");
        using var export = VaultStore.Open(exportPath, pw);
        export.Items.Should().ContainSingle().Which.Payload.Title.Should().Be("deploy", "trashed items are not exported");
        export.Hosts.Should().ContainSingle();
        export.LinksForHost(export.Hosts[0].Id).Should().ContainSingle();
        export.Header.VaultId.Should().NotBe(VaultStore.ReadHeader(VaultPath).VaultId);
    }

    [Fact]
    public void Verify_password_checks_without_side_effects()
    {
        using var store = CreateStore();
        using var right = Password();
        using var wrong = Password("nope");

        store.VerifyPassword(right).Should().BeTrue();
        store.VerifyPassword(wrong).Should().BeFalse();
        store.IsLocked.Should().BeFalse();
    }
}
