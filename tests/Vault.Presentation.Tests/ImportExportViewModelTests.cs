using Vault.Core;
using Vault.Core.Model;
using Vault.Import;
using Vault.Presentation.ViewModels;

namespace Vault.Presentation.Tests;

public class ImportExportViewModelTests
{
    private const string ChromeCsv = "name,url,username,password,note\nexample.com,https://example.com/,alice,Fake-Pw-1,\nbank.example.com,https://bank.example.com/,alice,Fake-Pw-2,n\n";

    [Fact]
    public async Task Chrome_csv_wizard_imports_then_skips_duplicates_and_deletes_source()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        var path = Path.Combine(h.Dir, "Chrome Passwords.csv");
        await File.WriteAllTextAsync(path, ChromeCsv, TestContext.Current.CancellationToken);
        var import = new ImportViewModel(h.Service, h.Files);

        import.Load(path);
        import.Error.Should().BeNull();
        import.Step.Should().Be(ImportStep.Map);
        import.DetectedText.Should().Contain("Chromium");
        import.Mapping.Single(m => m.Field == "password").Column.Should().Be(3);

        import.ContinueToReviewCommand.Execute(null);
        import.Step.Should().Be(ImportStep.Review);
        import.Preview.Should().HaveCount(2).And.OnlyContain(p => p.SecretMask == "••••••••" && p.Status == "New");
        import.Preview.Should().NotContain(p => (p.Detail ?? string.Empty).Contains("Fake-Pw", StringComparison.Ordinal));

        import.ImportCommand.Execute(null);
        import.Step.Should().Be(ImportStep.Done);
        h.Service.Store!.Items.Should().HaveCount(2);

        // Same file again: everything is a duplicate and is skipped by default.
        import.ResetCommand.Execute(null);
        import.Load(path);
        import.ContinueToReviewCommand.Execute(null);
        import.DuplicateCount.Should().Be(2);
        import.ImportCommand.Execute(null);
        h.Service.Store!.Items.Should().HaveCount(2);
        import.Summary.Should().Contain("skipped 2");

        import.IsPlaintextSource.Should().BeTrue();
        import.DeleteSourceCommand.Execute(null);
        File.Exists(path).Should().BeFalse();
    }

    [Fact]
    public async Task Merge_updates_existing_items()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        h.Service.Store!.AddItem(new WebLogin { Title = "example.com", Urls = ["https://example.com"], Username = "alice", Password = "old" });
        var path = Path.Combine(h.Dir, "c.csv");
        await File.WriteAllTextAsync(path, ChromeCsv, TestContext.Current.CancellationToken);
        var import = new ImportViewModel(h.Service, h.Files);

        import.Load(path);
        import.ContinueToReviewCommand.Execute(null);
        import.DuplicateAction = DuplicateAction.Merge;
        import.ImportCommand.Execute(null);

        h.Service.Store.Items.Should().HaveCount(2);
        h.Service.Store.Items.OfType<VaultItem>().Select(i => i.Payload).OfType<WebLogin>()
            .Single(w => w.Title == "example.com").Password.Should().Be("Fake-Pw-1");
    }

    [Fact]
    public async Task Encrypted_export_then_import_into_another_vault_with_fresh_ids()
    {
        using var source = new Harness();
        await source.CreateVaultAsync();
        var store = source.Service.Store!;
        var key = store.AddItem(new SshKey { Title = "deploy" });
        var host = store.SaveHost(new Host { Label = "prod", Addresses = [IpEntry.Parse("10.0.4.17")] });
        store.SaveLink(new HostLink(key.Id, host.Id) { Username = "deploy" });

        var exportPath = Path.Combine(source.Dir, "move.nxtvault");
        source.Files.Next = exportPath;
        var export = new ExportViewModel(source.Service, source.Files)
        {
            ExportPassword = "Export passphrase for moving 42!",
            ConfirmExportPassword = "Export passphrase for moving 42!",
        };
        await export.ExportEncryptedCommand.ExecuteAsync(null);
        File.Exists(exportPath).Should().BeTrue(export.Status);
        export.ExportPassword.Should().BeEmpty();

        using var target = new Harness();
        await target.CreateVaultAsync();
        var import = new ImportViewModel(target.Service, target.Files);
        import.Load(exportPath);
        import.NeedsExportPassword.Should().BeTrue();
        import.IsPlaintextSource.Should().BeFalse();

        import.ExportPassword = "wrong";
        import.OpenEncryptedCommand.Execute(null);
        import.Error.Should().Contain("Wrong export password");

        import.ExportPassword = "Export passphrase for moving 42!";
        import.OpenEncryptedCommand.Execute(null);
        import.Step.Should().Be(ImportStep.Review);
        import.ImportCommand.Execute(null);

        var imported = target.Service.Store!;
        imported.Items.Should().ContainSingle().Which.Id.Should().NotBe(key.Id);
        imported.Hosts.Should().ContainSingle().Which.Id.Should().NotBe(host.Id);
        imported.LinksForHost(imported.Hosts[0].Id).Should().ContainSingle().Which.Username.Should().Be("deploy");
    }

    [Fact]
    public async Task Plaintext_export_requires_master_password_and_acknowledgement()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        h.Service.Store!.AddItem(new WebLogin { Title = "w", Password = "=Fake-Formula" });
        var csvPath = Path.Combine(h.Dir, "plain.csv");
        h.Files.Next = csvPath;
        var export = new ExportViewModel(h.Service, h.Files) { MasterPassword = Harness.Pw };

        await export.ExportPlaintextCommand.ExecuteAsync(null);
        File.Exists(csvPath).Should().BeFalse("not acknowledged");

        export.UnderstandsPlaintextRisk = true;
        export.MasterPassword = "wrong";
        await export.ExportPlaintextCommand.ExecuteAsync(null);
        File.Exists(csvPath).Should().BeFalse("wrong password");
        export.MasterPassword.Should().BeEmpty();

        export.UnderstandsPlaintextRisk = true;
        export.MasterPassword = Harness.Pw;
        await export.ExportPlaintextCommand.ExecuteAsync(null);
        var text = await File.ReadAllTextAsync(csvPath, TestContext.Current.CancellationToken);
        text.Should().StartWith(NxtVaultCsv.TypeColumn).And.Contain("\"'=Fake-Formula\"");
    }

    [Fact]
    public async Task Hostile_files_are_reported_not_thrown()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        var import = new ImportViewModel(h.Service, h.Files);
        var path = Path.Combine(h.Dir, "evil.xlsx");
        await File.WriteAllBytesAsync(path, [0x50, 0x4B, 0x03, 0x04, 1, 2, 3], TestContext.Current.CancellationToken);

        import.Load(path);

        import.Error.Should().NotBeNull();
        h.Service.Store!.Items.Should().BeEmpty();
    }
}
