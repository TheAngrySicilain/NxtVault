using System.Collections.ObjectModel;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core;
using Vault.Core.Generation;
using Vault.Core.Model;
using Vault.Presentation.Services;

namespace Vault.Presentation.ViewModels;

/// <summary>A host linked to the item being edited, with a ready-made SSH command if one is safe to build.</summary>
public sealed record LinkedHostView(Guid HostId, string Label, string? Address, int? Port, string? Username, string? Role, string? SshCommand);

public sealed partial class ItemEditorViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IClipboardService _clipboard;

    [ObservableProperty]
    private string? _status;

    [ObservableProperty]
    private bool _isTrashed;

    public ItemEditorViewModel(VaultSessionService session, IClipboardService clipboard, VaultItem? item, ItemType type)
    {
        _session = session;
        _clipboard = clipboard;
        Id = item?.Id;
        Type = item?.Type ?? type;
        _isTrashed = item?.Payload.Meta.DeletedAt is not null;
        Fields = new ObservableCollection<FieldViewModel>(ItemFieldMapper.ToFields(item?.Payload ?? ItemFieldMapper.Empty(type)));
        foreach (var field in Fields)
        {
            field.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(FieldViewModel.Value) && field.Key is "username" or "hostname" or "ips" or "port")
                {
                    OnPropertyChanged(nameof(SshCommandText));
                }
            };
        }

        RefreshLinks();
    }

    public event EventHandler? Changed;

    public Guid? Id { get; private set; }

    public ItemType Type { get; }

    public bool IsNew => Id is null;

    public string Heading => IsNew ? "New " + ItemFieldMapper.DisplayName(Type).ToLowerInvariant() : ItemFieldMapper.DisplayName(Type);

    public ObservableCollection<FieldViewModel> Fields { get; }

    public ObservableCollection<LinkedHostView> LinkedHosts { get; } = [];

    /// <summary>"ssh user@host -p port" for server logins, if all parts are safe.</summary>
    public string? SshCommandText
    {
        get
        {
            if (Type != ItemType.ServerLogin)
            {
                return null;
            }

            var user = Field("username")?.Value;
            var host = Field("hostname")?.Value;
            if (string.IsNullOrWhiteSpace(host))
            {
                var ips = Field("ips");
                host = ips is null ? null : ItemFieldMapper.ParseIps(new FieldViewModel("tmp", "tmp", FieldKind.IpList, ips.Value)).FirstOrDefault(e => !e.IsRange)?.Value;
            }

            int? port = int.TryParse(Field("port")?.Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var p) ? p : null;
            return SshCommand.Build(user, host, port);
        }
    }

    [RelayCommand]
    private void Save()
    {
        var store = _session.Store ?? throw new InvalidOperationException("The vault is locked.");
        var payload = ItemFieldMapper.FromFields(Type, Fields);
        if (payload is null)
        {
            Status = "Fix the highlighted fields.";
            return;
        }

        try
        {
            var saved = Id is { } id ? store.UpdateItem(id, payload) : store.AddItem(payload);
            Id = saved.Id;
            Status = "Saved.";
            OnPropertyChanged(nameof(IsNew));
            OnPropertyChanged(nameof(Heading));
            OnPropertyChanged(nameof(SshCommandText));
            Changed?.Invoke(this, EventArgs.Empty);
        }
        catch (ArgumentException)
        {
            Status = "This item is too large to save.";
        }
    }

    [RelayCommand]
    private void Trash()
    {
        if (Id is not { } id)
        {
            return;
        }

        _session.Store!.TrashItem(id);
        IsTrashed = true;
        Status = "Moved to trash.";
        Changed?.Invoke(this, EventArgs.Empty);
    }

    [RelayCommand]
    private void Restore()
    {
        if (Id is not { } id)
        {
            return;
        }

        _session.Store!.RestoreItem(id);
        IsTrashed = false;
        Status = "Restored.";
        Changed?.Invoke(this, EventArgs.Empty);
    }

    [RelayCommand]
    private void Purge()
    {
        if (Id is not { } id || !IsTrashed)
        {
            return;
        }

        _session.Store!.PurgeItem(id);
        Id = null;
        Status = "Deleted permanently.";
        Changed?.Invoke(this, EventArgs.Empty);
    }

    [RelayCommand]
    private void Copy(FieldViewModel? field)
    {
        if (field is null || string.IsNullOrEmpty(field.Value))
        {
            return;
        }

        if (field.IsSecret)
        {
            var seconds = _session.Settings.ClipboardClearSeconds;
            _clipboard.CopySecret(field.Value, TimeSpan.FromSeconds(seconds));
            Status = $"{field.Label} copied. The clipboard clears in {seconds} s.";
        }
        else
        {
            _clipboard.CopyText(field.Value);
            Status = $"{field.Label} copied.";
        }
    }

    [RelayCommand]
    private static void ToggleReveal(FieldViewModel? field)
    {
        if (field is not null)
        {
            field.IsRevealed = !field.IsRevealed;
        }
    }

    [RelayCommand]
    private void Generate(FieldViewModel? field)
    {
        if (field is null || !field.CanGenerate)
        {
            return;
        }

        using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = 24 });
        field.Value = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan);
        Status = "Generated a 24-character password. Save to keep it.";
    }

    [RelayCommand]
    private void CopySsh(string? command)
    {
        var text = command ?? SshCommandText;
        if (string.IsNullOrEmpty(text))
        {
            Status = "Add a valid hostname or IP (and a username) to build an SSH command.";
            return;
        }

        _clipboard.CopyText(text);
        Status = "SSH command copied.";
    }

    public void RefreshLinks()
    {
        LinkedHosts.Clear();
        var store = _session.Store;
        if (store is null || Id is not { } id)
        {
            return;
        }

        foreach (var link in store.LinksForItem(id))
        {
            var host = store.GetHost(link.HostId);
            if (host is null)
            {
                continue;
            }

            var address = host.Hostname ?? host.Addresses.FirstOrDefault(a => !a.IsRange)?.Value;
            var port = link.Port ?? host.DefaultPort;
            LinkedHosts.Add(new LinkedHostView(host.Id, host.Label, address, port, link.Username, link.Role, SshCommand.Build(link.Username, address, port)));
        }
    }

    private FieldViewModel? Field(string key) => Fields.FirstOrDefault(f => f.Key == key);
}
