using Vault.Core;
using Vault.Core.Model;
using Vault.Presentation.ViewModels;

namespace Vault.Presentation.Tests;

public class FieldMapperTests
{
    public static TheoryData<ItemType> Types() => [.. Enum.GetValues<ItemType>()];

    [Theory]
    [MemberData(nameof(Types))]
    public void Empty_payload_with_title_round_trips(ItemType type)
    {
        var fields = ItemFieldMapper.ToFields(ItemFieldMapper.Empty(type));
        fields.Single(f => f.Key == "title").Value = "Example";

        var payload = ItemFieldMapper.FromFields(type, fields);

        payload.Should().NotBeNull();
        payload!.Type.Should().Be(type);
        payload.Title.Should().Be("Example");
    }

    [Fact]
    public void Server_fields_round_trip()
    {
        var original = new ServerLogin
        {
            Title = "db",
            Hostname = "db01.example.test",
            IpAddresses = [IpEntry.Parse("10.0.4.17", "private"), IpEntry.Parse("2001:db8::5")],
            Port = 2222,
            Protocol = ServerProtocol.Sftp,
            Username = "root",
            Password = "Fake pw with spaces ",
            Environment = "prod",
            Notes = "line1\nline2",
            Tags = ["a", "b"],
        };

        var back = (ServerLogin)ItemFieldMapper.FromFields(ItemType.ServerLogin, ItemFieldMapper.ToFields(original))!;

        back.Should().BeEquivalentTo(original, o => o.Excluding(p => p.Notes).Excluding(p => p.Meta));
        back.Password.Should().Be("Fake pw with spaces ", "secrets are not trimmed");
    }

    [Fact]
    public void Invalid_values_are_flagged_without_saving()
    {
        var fields = ItemFieldMapper.ToFields(new ServerLogin());
        fields.Single(f => f.Key == "ips").Value = "10.0.4.17\n10.1";
        fields.Single(f => f.Key == "port").Value = "70000";

        ItemFieldMapper.FromFields(ItemType.ServerLogin, fields).Should().BeNull();
        fields.Single(f => f.Key == "title").Error.Should().NotBeNull();
        fields.Single(f => f.Key == "ips").Error.Should().Contain("Line 2");
        fields.Single(f => f.Key == "port").Error.Should().NotBeNull();
    }

    [Fact]
    public void Bad_date_is_flagged()
    {
        var fields = ItemFieldMapper.ToFields(new ApiKey { Title = "k" });
        fields.Single(f => f.Key == "expires").Value = "31/12/2026";
        ItemFieldMapper.FromFields(ItemType.ApiKey, fields).Should().BeNull();
    }

    [Fact]
    public void Secret_fields_do_not_reveal_values_in_ToString()
    {
        var field = new FieldViewModel("password", "Password", FieldKind.Secret, "hunter2");
        field.ToString().Should().NotContain("hunter2");
        field.IsSecret.Should().BeTrue();
    }
}

public class EditorAndListTests
{
    [Fact]
    public async Task Create_edit_copy_and_trash_an_item()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        var vault = new VaultViewModel(h.Service, h.Clipboard, h.Files);

        vault.NewItemCommand.Execute(ItemType.ServerLogin);
        var editor = (ItemEditorViewModel)vault.Detail!;
        editor.IsNew.Should().BeTrue();
        Set(editor, "title", "prod-db-01");
        Set(editor, "hostname", "db01.example.test");
        Set(editor, "username", "deploy");
        Set(editor, "port", "2222");
        Set(editor, "ips", "10.0.4.17");
        editor.SshCommandText.Should().Be("ssh deploy@db01.example.test -p 2222");

        editor.GenerateCommand.Execute(editor.Fields.Single(f => f.Key == "password"));
        editor.Fields.Single(f => f.Key == "password").Value.Should().HaveLength(24);

        editor.SaveCommand.Execute(null);
        editor.IsNew.Should().BeFalse();
        vault.Items.Should().ContainSingle(i => i.Title == "prod-db-01" && i.Subtitle == "deploy @ db01.example.test");

        editor.CopyCommand.Execute(editor.Fields.Single(f => f.Key == "password"));
        editor.CopyCommand.Execute(editor.Fields.Single(f => f.Key == "username"));
        h.Clipboard.Copies.Should().HaveCount(2);
        h.Clipboard.Copies[0].ClearAfter.Should().Be(TimeSpan.FromSeconds(30), "secrets clear after the configured delay");
        h.Clipboard.Copies[1].ClearAfter.Should().BeNull();

        vault.SearchText = "10.0.4.0/24";
        vault.Items.Should().ContainSingle();
        vault.SearchText = "nothing-matches";
        vault.Items.Should().BeEmpty();
        vault.SearchText = string.Empty;

        editor.TrashCommand.Execute(null);
        vault.Items.Should().BeEmpty();
        vault.Section = VaultSection.Trash;
        vault.Items.Should().ContainSingle();
    }

    [Fact]
    public async Task Unsafe_ssh_parts_produce_no_command()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        var editor = new ItemEditorViewModel(h.Service, h.Clipboard, null, ItemType.ServerLogin);
        Set(editor, "hostname", "-oProxyCommand=calc");
        Set(editor, "username", "root");

        editor.SshCommandText.Should().BeNull();
        editor.CopySshCommand.Execute(null);
        h.Clipboard.Copies.Should().BeEmpty();
    }

    [Fact]
    public async Task Hosts_view_links_items_and_warns_on_duplicate_ips()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        var store = h.Service.Store!;
        var key = store.AddItem(new SshKey { Title = "deploy key", Username = "deploy" });
        store.AddItem(new ServerLogin { Title = "other", IpAddresses = [IpEntry.Parse("10.0.4.17")] });
        var hosts = new HostsViewModel(h.Service, h.Clipboard);

        hosts.NewHostCommand.Execute(null);
        hosts.Fields.Single(f => f.Key == "label").Value = "prod-db-01";
        hosts.Fields.Single(f => f.Key == "addresses").Value = "10.0.4.17 private";
        hosts.Fields.Single(f => f.Key == "port").Value = "22";
        hosts.SaveHostCommand.Execute(null);

        hosts.HostList.Should().ContainSingle();
        hosts.DuplicateWarnings.Should().ContainSingle(w => w.StartsWith("10.0.4.17", StringComparison.Ordinal));

        hosts.LinkItem = hosts.Candidates.Single(c => c.Id == key.Id);
        hosts.LinkRole = "target";
        hosts.AddLinkCommand.Execute(null);

        hosts.Links.Should().ContainSingle().Which.SshCommand.Should().Be("ssh deploy@10.0.4.17");
        store.Index.Search("10.0.4.17").Should().HaveCount(2);
    }

    [Fact]
    public async Task Setup_rejects_weak_passwords_and_requires_recovery_confirmation()
    {
        using var h = new Harness();
        h.Service.KdfOverride.Should().NotBeNull();
        var setup = new SetupViewModel(h.Service, h.Files) { VaultPath = h.VaultPath };
        var completed = false;
        setup.Completed += (_, _) => completed = true;

        setup.Password = setup.ConfirmPassword = "password1";
        await setup.CreateCommand.ExecuteAsync(null);
        setup.Error.Should().NotBeNull();
        File.Exists(h.VaultPath).Should().BeFalse();

        setup.Password = Harness.Pw;
        setup.ConfirmPassword = Harness.Pw + "x";
        await setup.CreateCommand.ExecuteAsync(null);
        setup.Error.Should().Contain("match");

        setup.ConfirmPassword = Harness.Pw;
        setup.UseSecretKey = true;
        await setup.CreateCommand.ExecuteAsync(null);
        setup.ShowRecoverySheet.Should().BeTrue();
        setup.Password.Should().BeEmpty("typed passwords are cleared from the view model");

        setup.ConfirmLastGroup = "XXXXX";
        setup.FinishRecoverySheetCommand.Execute(null);
        completed.Should().BeFalse();

        setup.ConfirmLastGroup = setup.SecretKeyText!.Split('-')[^1].ToLowerInvariant();
        setup.FinishRecoverySheetCommand.Execute(null);
        completed.Should().BeTrue();
        setup.SecretKeyText.Should().BeNull();
    }

    [Fact]
    public async Task Shell_navigates_and_auto_locks()
    {
        using var h = new Harness();
        var shell = new ShellViewModel(h.Service, h.Clipboard, h.Files);
        shell.Start();
        shell.Current.Should().BeOfType<SetupViewModel>();

        await h.CreateVaultAsync();
        shell.Current.Should().BeOfType<VaultViewModel>();

        shell.OnIdleSample(new Services.IdleSample(TimeSpan.FromMinutes(1), false, false, TimeSpan.FromSeconds(2)));
        shell.IsUnlocked.Should().BeTrue();

        shell.OnIdleSample(new Services.IdleSample(TimeSpan.Zero, true, false, TimeSpan.FromSeconds(2)));
        shell.IsUnlocked.Should().BeFalse();
        shell.Current.Should().BeOfType<UnlockViewModel>();

        var unlock = (UnlockViewModel)shell.Current!;
        unlock.Password = "wrong";
        await unlock.UnlockCommand.ExecuteAsync(null);
        unlock.Error.Should().Be("Wrong password or Secret Key.");
        unlock.Password.Should().BeEmpty();

        unlock.Password = Harness.Pw;
        await unlock.UnlockCommand.ExecuteAsync(null);
        shell.Current.Should().BeOfType<VaultViewModel>();
    }

    private static void Set(ItemEditorViewModel editor, string key, string value) =>
        editor.Fields.Single(f => f.Key == key).Value = value;
}
