using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core;
using Vault.Core.Model;
using Vault.Presentation.Services;
using Vault.Storage;

namespace Vault.Presentation.ViewModels;

public enum VaultSection
{
    All,
    WebLogins,
    Servers,
    SshKeys,
    ApiKeys,
    Notes,
    Databases,
    Hosts,
    Generator,
    Import,
    Export,
    Settings,
    Trash,
}

/// <summary>A list row. Only non-secret fields.</summary>
public sealed record ItemSummary(Guid Id, ItemType Type, string Title, string? Subtitle, string? Environment, string? ViaHost);

/// <summary>The unlocked vault: sections, search, list, and the active editor or tool.</summary>
public sealed partial class VaultViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IClipboardService _clipboard;

    [ObservableProperty]
    private VaultSection _section = VaultSection.All;

    [ObservableProperty]
    private string _searchText = string.Empty;

    [ObservableProperty]
    private string? _environmentFilter;

    [ObservableProperty]
    private ItemSummary? _selectedItem;

    [ObservableProperty]
    private ObservableObject? _detail;

    public VaultViewModel(VaultSessionService session, IClipboardService clipboard, IFileDialogService files)
    {
        _session = session;
        _clipboard = clipboard;
        Hosts = new HostsViewModel(session, clipboard);
        Generator = new GeneratorViewModel(clipboard, session);
        Settings = new SettingsViewModel(session);
        Import = new ImportViewModel(session, files);
        Import.Imported += (_, _) =>
        {
            Refresh();
            Hosts.Refresh();
        };
        Export = new ExportViewModel(session, files);
        Refresh();
    }

    public ObservableCollection<ItemSummary> Items { get; } = [];

    public HostsViewModel Hosts { get; }

    public GeneratorViewModel Generator { get; }

    public SettingsViewModel Settings { get; }

    public ImportViewModel Import { get; }

    public ExportViewModel Export { get; }

    public IReadOnlyList<string> Environments { get; } = ["", "prod", "staging", "dev"];

    /// <summary>Shown as a warning bar when some records failed to load or look tampered with.</summary>
    public string? IssuesBanner
    {
        get
        {
            var issues = _session.Store?.Issues;
            if (issues is null || issues.Count == 0)
            {
                return null;
            }

            var failed = issues.Count(i => i.Problem is RecordProblem.AuthenticationFailed or RecordProblem.InvalidContents);
            var mismatched = issues.Count(i => i.Problem == RecordProblem.MetadataMismatch);
            var dangling = issues.Count(i => i.Problem == RecordProblem.DanglingLink);
            var parts = new List<string>();
            if (failed > 0)
            {
                parts.Add($"{failed} record(s) failed integrity checks and were not loaded");
            }

            if (mismatched > 0)
            {
                parts.Add($"{mismatched} item(s) have altered timestamps");
            }

            if (dangling > 0)
            {
                parts.Add($"{dangling} host link(s) point to missing records");
            }

            return "The vault file may have been tampered with: " + string.Join("; ", parts) + ". Restore from a backup if you did not expect this.";
        }
    }

    partial void OnSectionChanged(VaultSection value)
    {
        Detail = value switch
        {
            VaultSection.Hosts => Hosts,
            VaultSection.Generator => Generator,
            VaultSection.Settings => Settings,
            VaultSection.Import => Import,
            VaultSection.Export => Export,
            _ => null,
        };
        if (value == VaultSection.Hosts)
        {
            Hosts.Refresh();
        }

        Refresh();
    }

    partial void OnSearchTextChanged(string value) => Refresh();

    partial void OnEnvironmentFilterChanged(string? value) => Refresh();

    partial void OnSelectedItemChanged(ItemSummary? value)
    {
        if (value is null || _session.Store?.GetItem(value.Id) is not { } item)
        {
            return;
        }

        OpenEditor(new ItemEditorViewModel(_session, _clipboard, item, item.Type));
    }

    [RelayCommand]
    private void NewItem(ItemType type)
    {
        SelectedItem = null;
        OpenEditor(new ItemEditorViewModel(_session, _clipboard, null, type));
    }

    [RelayCommand]
    private void Lock() => _session.Lock();

    public void Refresh()
    {
        var store = _session.Store;
        Items.Clear();
        if (store is null || IsToolSection(Section))
        {
            return;
        }

        var includeDeleted = Section == VaultSection.Trash;
        var pool = includeDeleted ? store.TrashedItems : store.Items;
        Dictionary<Guid, Guid?>? matches = null;
        if (!string.IsNullOrWhiteSpace(SearchText))
        {
            matches = store.Index.Search(SearchText, includeDeleted).ToDictionary(h => h.ItemId, h => h.ViaHostId);
        }

        foreach (var item in pool.OrderBy(i => i.Payload.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            if (!InSection(item.Type) || (matches is not null && !matches.ContainsKey(item.Id)))
            {
                continue;
            }

            var environment = Environment(item.Payload);
            if (!string.IsNullOrEmpty(EnvironmentFilter) && !string.Equals(environment, EnvironmentFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string? via = null;
            if (matches is not null && matches[item.Id] is { } hostId)
            {
                via = store.GetHost(hostId)?.Label;
            }

            Items.Add(new ItemSummary(item.Id, item.Type, item.Payload.Title, Subtitle(item.Payload), environment, via));
        }

        OnPropertyChanged(nameof(IssuesBanner));
    }

    public static bool IsToolSection(VaultSection section) =>
        section is VaultSection.Hosts or VaultSection.Generator or VaultSection.Settings or VaultSection.Import or VaultSection.Export;

    private void OpenEditor(ItemEditorViewModel editor)
    {
        editor.Changed += (_, _) => Refresh();
        Detail = editor;
    }

    private bool InSection(ItemType type) => Section switch
    {
        VaultSection.WebLogins => type == ItemType.WebLogin,
        VaultSection.Servers => type == ItemType.ServerLogin,
        VaultSection.SshKeys => type == ItemType.SshKey,
        VaultSection.ApiKeys => type == ItemType.ApiKey,
        VaultSection.Notes => type == ItemType.SecureNote,
        VaultSection.Databases => type == ItemType.DatabaseCredential,
        _ => true,
    };

    private static string? Subtitle(ItemPayload payload) => payload switch
    {
        WebLogin p => p.Username ?? (p.Urls.Count > 0 ? p.Urls[0] : null),
        ServerLogin p => JoinNonEmpty(p.Username, p.Hostname ?? (p.IpAddresses.Count > 0 ? p.IpAddresses[0].Value : null)),
        SshKey p => JoinNonEmpty(p.KeyType, p.Username),
        ApiKey p => p.Service ?? p.KeyId,
        DatabaseCredential p => JoinNonEmpty(p.Engine, p.Host ?? (p.IpAddresses.Count > 0 ? p.IpAddresses[0].Value : null)),
        _ => null,
    };

    private static string? Environment(ItemPayload payload) => payload switch
    {
        ServerLogin p => p.Environment,
        ApiKey p => p.Environment,
        _ => null,
    };

    private static string? JoinNonEmpty(string? a, string? b) =>
        (a, b) switch
        {
            (null or "", null or "") => null,
            (null or "", _) => b,
            (_, null or "") => a,
            _ => a + " @ " + b,
        };
}
