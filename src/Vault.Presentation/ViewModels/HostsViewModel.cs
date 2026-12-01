using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core.Model;
using Vault.Presentation.Services;

namespace Vault.Presentation.ViewModels;

public sealed record HostSummary(Guid Id, string Label, string? Hostname, string Addresses, int LinkedCount);

public sealed record HostLinkView(Guid ItemId, string ItemTitle, string ItemType, int? Port, string? Username, string? Role, string? SshCommand);

public sealed record LinkCandidate(Guid Id, string Title);

/// <summary>
/// The Hosts view (PLAN.md §3.2): one server with every login, key and API key linked to it,
/// IP/CIDR search across hosts, and duplicate-IP warnings.
/// </summary>
public sealed partial class HostsViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IClipboardService _clipboard;

    [ObservableProperty]
    private HostSummary? _selectedHost;

    [ObservableProperty]
    private string _search = string.Empty;

    [ObservableProperty]
    private string? _status;

    [ObservableProperty]
    private LinkCandidate? _linkItem;

    [ObservableProperty]
    private string _linkPort = string.Empty;

    [ObservableProperty]
    private string _linkUsername = string.Empty;

    [ObservableProperty]
    private string _linkRole = string.Empty;

    private Guid? _editingId;

    public HostsViewModel(VaultSessionService session, IClipboardService clipboard)
    {
        _session = session;
        _clipboard = clipboard;
    }

    public ObservableCollection<HostSummary> HostList { get; } = [];

    public ObservableCollection<FieldViewModel> Fields { get; } = [];

    public ObservableCollection<HostLinkView> Links { get; } = [];

    public ObservableCollection<LinkCandidate> Candidates { get; } = [];

    public ObservableCollection<string> DuplicateWarnings { get; } = [];

    public bool IsEditing => Fields.Count > 0;

    partial void OnSearchChanged(string value) => Refresh();

    partial void OnSelectedHostChanged(HostSummary? value)
    {
        if (value is not null && _session.Store?.GetHost(value.Id) is { } host)
        {
            Edit(host);
        }
    }

    [RelayCommand]
    private void NewHost()
    {
        SelectedHost = null;
        Edit(new Host());
    }

    [RelayCommand]
    private void SaveHost()
    {
        var store = _session.Store ?? throw new InvalidOperationException("The vault is locked.");
        var f = Fields.ToDictionary(x => x.Key, StringComparer.Ordinal);
        foreach (var field in Fields)
        {
            field.Error = null;
        }

        var label = f["label"].Value.Trim();
        if (label.Length == 0)
        {
            f["label"].Error = "A name is required.";
        }

        var addresses = ItemFieldMapper.ParseIps(f["addresses"]);
        int? port = null;
        if (!string.IsNullOrWhiteSpace(f["port"].Value))
        {
            if (int.TryParse(f["port"].Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is >= 1 and <= 65535)
            {
                port = p;
            }
            else
            {
                f["port"].Error = "Port must be a number from 1 to 65535.";
            }
        }

        if (Fields.Any(x => x.Error is not null))
        {
            Status = "Fix the highlighted fields.";
            return;
        }

        var saved = store.SaveHost(new Host
        {
            Id = _editingId ?? Guid.Empty,
            Label = label,
            Hostname = NullIfEmpty(f["hostname"].Value),
            Addresses = addresses,
            DefaultPort = port,
            Environment = NullIfEmpty(f["environment"].Value),
            Notes = NullIfEmpty(f["notes"].Value),
        });
        _editingId = saved.Id;
        Status = "Host saved.";
        Refresh();
        LoadLinks();
    }

    [RelayCommand]
    private void DeleteHost()
    {
        if (_editingId is not { } id)
        {
            return;
        }

        _session.Store!.DeleteHost(id);
        _editingId = null;
        Fields.Clear();
        Links.Clear();
        OnPropertyChanged(nameof(IsEditing));
        Status = "Host deleted. Linked items were kept.";
        Refresh();
    }

    [RelayCommand]
    private void AddLink()
    {
        if (_editingId is not { } hostId || LinkItem is null)
        {
            Status = "Save the host and pick an item to link.";
            return;
        }

        int? port = null;
        if (!string.IsNullOrWhiteSpace(LinkPort))
        {
            if (!int.TryParse(LinkPort.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var p) || p is < 1 or > 65535)
            {
                Status = "Port must be a number from 1 to 65535.";
                return;
            }

            port = p;
        }

        _session.Store!.SaveLink(new HostLink(LinkItem.Id, hostId) { Port = port, Username = NullIfEmpty(LinkUsername), Role = NullIfEmpty(LinkRole) });
        LinkItem = null;
        LinkPort = LinkUsername = LinkRole = string.Empty;
        Status = "Linked.";
        LoadLinks();
        Refresh();
    }

    [RelayCommand]
    private void RemoveLink(HostLinkView? link)
    {
        if (link is null || _editingId is not { } hostId)
        {
            return;
        }

        _session.Store!.DeleteLink(link.ItemId, hostId);
        LoadLinks();
        Refresh();
    }

    [RelayCommand]
    private void CopySsh(string? command)
    {
        if (string.IsNullOrEmpty(command))
        {
            Status = "Add a hostname or IP and a username to build an SSH command.";
            return;
        }

        _clipboard.CopyText(command);
        Status = "SSH command copied.";
    }

    public void Refresh()
    {
        var store = _session.Store;
        HostList.Clear();
        DuplicateWarnings.Clear();
        if (store is null)
        {
            return;
        }

        IEnumerable<Host> hosts = store.Hosts;
        if (!string.IsNullOrWhiteSpace(Search))
        {
            var byIp = store.Index.FindHosts(Search).ToHashSet();
            hosts = hosts.Where(h => byIp.Contains(h.Id)
                || h.Label.Contains(Search, StringComparison.OrdinalIgnoreCase)
                || (h.Hostname?.Contains(Search, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        foreach (var host in hosts.OrderBy(h => h.Label, StringComparer.CurrentCultureIgnoreCase))
        {
            HostList.Add(new HostSummary(host.Id, host.Label, host.Hostname, string.Join(", ", host.Addresses.Select(a => a.Value)), store.LinksForHost(host.Id).Count));
        }

        foreach (var duplicate in store.Index.FindDuplicateAddresses())
        {
            var owners = duplicate.HostIds.Select(id => store.GetHost(id)?.Label)
                .Concat(duplicate.ItemIds.Select(id => store.GetItem(id)?.Payload.Title))
                .Where(n => n is not null);
            DuplicateWarnings.Add($"{duplicate.Value} is used by: {string.Join(", ", owners)}");
        }
    }

    private void Edit(Host host)
    {
        _editingId = host.Id == Guid.Empty ? null : host.Id;
        Fields.Clear();
        Fields.Add(new FieldViewModel("label", "Name", FieldKind.Text, host.Label));
        Fields.Add(new FieldViewModel("hostname", "Hostname", FieldKind.Text, host.Hostname));
        Fields.Add(new FieldViewModel("addresses", "IP addresses", FieldKind.IpList, ItemFieldMapper.IpLines(host.Addresses)));
        Fields.Add(new FieldViewModel("port", "Default port", FieldKind.Number, host.DefaultPort?.ToString(CultureInfo.InvariantCulture)));
        Fields.Add(new FieldViewModel("environment", "Environment", FieldKind.Choice, host.Environment, ["", "prod", "staging", "dev"]));
        Fields.Add(new FieldViewModel("notes", "Notes", FieldKind.Multiline, host.Notes));
        OnPropertyChanged(nameof(IsEditing));
        Status = null;
        LoadLinks();
    }

    private void LoadLinks()
    {
        Links.Clear();
        Candidates.Clear();
        var store = _session.Store;
        if (store is null || _editingId is not { } hostId || store.GetHost(hostId) is not { } host)
        {
            return;
        }

        var linked = new HashSet<Guid>();
        foreach (var link in store.LinksForHost(hostId))
        {
            if (store.GetItem(link.ItemId) is not { } item)
            {
                continue;
            }

            linked.Add(item.Id);
            var address = host.Hostname ?? host.Addresses.FirstOrDefault(a => !a.IsRange)?.Value;
            var port = link.Port ?? host.DefaultPort;
            var user = link.Username ?? (item.Payload as ServerLogin)?.Username ?? (item.Payload as SshKey)?.Username;
            Links.Add(new HostLinkView(item.Id, item.Payload.Title, ItemFieldMapper.DisplayName(item.Type), port, user, link.Role, SshCommand.Build(user, address, port)));
        }

        foreach (var item in store.Items.Where(i => !linked.Contains(i.Id)).OrderBy(i => i.Payload.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            Candidates.Add(new LinkCandidate(item.Id, $"{item.Payload.Title} ({ItemFieldMapper.DisplayName(item.Type)})"));
        }
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
