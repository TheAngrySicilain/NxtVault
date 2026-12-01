using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Import;
using Vault.Import.Ssh;
using Vault.Presentation.Services;
using Vault.Storage;

namespace Vault.Presentation.ViewModels;

public enum ImportStep
{
    Choose,
    Map,
    Review,
    Done,
}

public enum ImportKind
{
    Table,
    EncryptedVault,
    SshKey,
    SshConfig,
}

/// <summary>One "target field ← source column" row in the mapping step.</summary>
public sealed partial class MappingRow : ObservableObject
{
    [ObservableProperty]
    private int _selectedIndex;

    public MappingRow(string field, IReadOnlyList<string> options, int column)
    {
        Field = field;
        Label = ImportFields.Label(field);
        Options = options;
        _selectedIndex = column + 1; // 0 = "(not imported)"
    }

    public string Field { get; }

    public string Label { get; }

    public IReadOnlyList<string> Options { get; }

    public int? Column => SelectedIndex > 0 ? SelectedIndex - 1 : null;
}

/// <summary>Preview row: masked so secrets are never shown in the wizard.</summary>
public sealed record PreviewRow(int SourceRow, string Title, string? Detail, string SecretMask, string Status);

/// <summary>Import wizard (PLAN.md §5.3).</summary>
public sealed partial class ImportViewModel : ObservableObject
{
    private const int PreviewCount = 20;
    private readonly VaultSessionService _session;
    private readonly IFileDialogService _files;
    private byte[]? _bytes;
    private ImportTable? _table;
    private IReadOnlyList<ImportCandidate> _candidates = [];
    private IReadOnlyList<Guid?> _existing = [];
    private IReadOnlySet<int> _repeats = new HashSet<int>();
    private IReadOnlyList<Host> _hosts = [];
    private IReadOnlyList<HostLink> _links = [];

    [ObservableProperty]
    private ImportStep _step = ImportStep.Choose;

    [ObservableProperty]
    private string? _sourcePath;

    [ObservableProperty]
    private ImportKind _kind;

    [ObservableProperty]
    private string? _detectedText;

    [ObservableProperty]
    private ItemType _targetType = ItemType.WebLogin;

    [ObservableProperty]
    private string? _selectedSheet;

    [ObservableProperty]
    private string _exportPassword = string.Empty;

    [ObservableProperty]
    private DuplicateAction _duplicateAction = DuplicateAction.Skip;

    [ObservableProperty]
    private string? _summary;

    [ObservableProperty]
    private string? _error;

    [ObservableProperty]
    private bool _sourceDeleted;

    public ImportViewModel(VaultSessionService session, IFileDialogService files)
    {
        _session = session;
        _files = files;
    }

    public event EventHandler? Imported;

    public ObservableCollection<MappingRow> Mapping { get; } = [];

    public ObservableCollection<PreviewRow> Preview { get; } = [];

    public ObservableCollection<string> Warnings { get; } = [];

    public ObservableCollection<string> Sheets { get; } = [];

    public IReadOnlyList<ItemType> TargetTypes { get; } = [.. Enum.GetValues<ItemType>()];

    public int DuplicateCount => _existing.Count(e => e is not null) + _repeats.Count;

    public int CandidateCount => _candidates.Count;

    public bool NeedsExportPassword => Kind == ImportKind.EncryptedVault;

    public bool IsPlaintextSource => Kind is ImportKind.Table;

    [RelayCommand]
    private async Task PickFileAsync()
    {
        var path = await _files.PickImportFileAsync().ConfigureAwait(true);
        if (path is not null)
        {
            Load(path);
        }
    }

    /// <summary>Reads and classifies the file. Hostile input: every failure is reported, never thrown.</summary>
    public void Load(string path)
    {
        Error = null;
        Warnings.Clear();
        Sheets.Clear();
        SourceDeleted = false;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > ImportLimits.MaxFileBytes)
            {
                Error = info.Exists ? "The file is too large to import." : "The file was not found.";
                return;
            }

            _bytes = File.ReadAllBytes(path);
            SourcePath = path;
            var name = Path.GetFileName(path);
            var extension = Path.GetExtension(path).ToLowerInvariant();

            if (extension is ".nxtvault" or ".nxtbak")
            {
                Kind = ImportKind.EncryptedVault;
                DetectedText = "Encrypted NxtVault export. Enter its export password to continue.";
            }
            else if (SshKeyParser.LooksLikeKey(_bytes))
            {
                Kind = ImportKind.SshKey;
                DetectedText = "SSH key file.";
            }
            else if (name.Equals("config", StringComparison.OrdinalIgnoreCase) || extension is ".sshconfig" or ".conf")
            {
                Kind = ImportKind.SshConfig;
                DetectedText = "SSH config: hosts will be created and linked to SSH keys already in the vault by file name.";
            }
            else
            {
                Kind = ImportKind.Table;
                if (extension is ".xlsx" or ".xlsm")
                {
                    foreach (var sheet in Vault.Import.Xlsx.XlsxReader.ListSheets(_bytes))
                    {
                        Sheets.Add(sheet);
                    }

                    _suppressReload = true;
                    SelectedSheet = Sheets.FirstOrDefault();
                    _suppressReload = false;
                }

                ReadTable();
            }

            OnPropertyChanged(nameof(NeedsExportPassword));
            OnPropertyChanged(nameof(IsPlaintextSource));
            Step = Kind == ImportKind.Table ? ImportStep.Map : ImportStep.Choose;
            if (Kind is ImportKind.SshKey or ImportKind.SshConfig)
            {
                PrepareNonTable();
            }
        }
        catch (ImportFormatException ex)
        {
            Error = ex.Message;
        }
        catch (IOException)
        {
            Error = "The file could not be read.";
        }
        catch (UnauthorizedAccessException)
        {
            Error = "You do not have permission to read that file.";
        }
    }

    partial void OnSelectedSheetChanged(string? value)
    {
        if (!_suppressReload && _bytes is not null && Kind == ImportKind.Table)
        {
            try
            {
                ReadTable();
            }
            catch (ImportFormatException ex)
            {
                Error = ex.Message;
            }
        }
    }

    partial void OnTargetTypeChanged(ItemType value)
    {
        if (!_suppressReload && _table is not null)
        {
            BuildMapping();
        }
    }

    [RelayCommand]
    private void OpenEncrypted()
    {
        if (_bytes is null || SourcePath is null)
        {
            return;
        }

        try
        {
            using var pw = PasswordEncoding.FromChars(ExportPassword);
            using var export = VaultStore.Open(SourcePath, pw);
            var (items, hosts, links) = export.Snapshot();

            // Fresh ids so nothing can collide with (or overwrite) existing records.
            var itemIds = items.ToDictionary(i => i.Id, _ => Uuid.NewRandom());
            var hostIds = hosts.ToDictionary(h => h.Id, _ => Uuid.NewRandom());
            _candidates = [.. items.Select((i, n) => new ImportCandidate(n + 1, i.Payload, []))];
            _hosts = [.. hosts.Select(h => h with { Id = hostIds[h.Id] })];
            _links = [.. links.Select(l => l with { ItemId = itemIds[l.ItemId], HostId = hostIds[l.HostId] })];
            _pendingIds = [.. items.Select(i => itemIds[i.Id])];
            Analyze();
        }
        catch (VaultAuthenticationException)
        {
            Error = "Wrong export password, or the file was tampered with.";
        }
        catch (VaultException)
        {
            Error = "This file is not a valid NxtVault export.";
        }
        catch (IOException)
        {
            Error = "The file could not be opened.";
        }
        catch (ArgumentException)
        {
            Error = "Enter the export password.";
        }
        finally
        {
            ExportPassword = string.Empty;
        }
    }

    private IReadOnlyList<Guid>? _pendingIds;
    private bool _suppressReload;

    [RelayCommand]
    private void ContinueToReview()
    {
        if (_table is null)
        {
            return;
        }

        var mapping = new ColumnMapping(Mapping.Where(m => m.Column is not null).ToDictionary(m => m.Field, m => m.Column!.Value, StringComparer.Ordinal));
        if (mapping.Columns.Count == 0)
        {
            Error = "Map at least one column.";
            return;
        }

        _candidates = ImportMapper.BuildCandidates(_table, mapping, TargetType);
        _hosts = [];
        _links = [];
        _pendingIds = null;
        Analyze();
    }

    [RelayCommand]
    private void Back() => Step = Kind == ImportKind.Table ? ImportStep.Map : ImportStep.Choose;

    [RelayCommand]
    private void Import()
    {
        var store = _session.Store ?? throw new InvalidOperationException("The vault is locked.");
        var newItems = new List<VaultItem>();
        var updates = new List<VaultItem>();
        var skipped = 0;
        var idMap = new Dictionary<int, Guid>();
        for (var i = 0; i < _candidates.Count; i++)
        {
            var candidate = _candidates[i];
            var newId = _pendingIds?[i] ?? Uuid.NewRandom();
            var existingId = _existing[i];
            var repeat = _repeats.Contains(i);
            if ((existingId is not null || repeat) && DuplicateAction == DuplicateAction.Skip)
            {
                skipped++;
                continue;
            }

            if (existingId is { } id && DuplicateAction == DuplicateAction.Merge && store.GetItem(id) is { } current)
            {
                updates.Add(current with { Payload = ImportMerge.Merge(current.Payload, candidate.Payload) });
                idMap[i] = id;
                continue;
            }

            newItems.Add(new VaultItem(newId, candidate.Payload));
            idMap[i] = newId;
        }

        // Links from an encrypted export only for items that were actually imported.
        var importedIds = newItems.Select(n => n.Id).ToHashSet();
        var links = _links.Where(l => importedIds.Contains(l.ItemId)).ToList();

        try
        {
            store.ImportBatch(newItems, updates, _hosts, links);
        }
        catch (ArgumentException)
        {
            Error = "The import could not be applied. Nothing was changed.";
            return;
        }

        Summary = $"Imported {newItems.Count} new item(s), merged {updates.Count}, skipped {skipped}"
            + (_hosts.Count > 0 ? $", created {_hosts.Count} host(s) and {links.Count} link(s)." : ".");
        Step = ImportStep.Done;
        Imported?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Overwrite-then-delete the plaintext source (best effort; see warning text).</summary>
    [RelayCommand]
    private void DeleteSource()
    {
        if (SourcePath is null || Kind is not (ImportKind.Table or ImportKind.SshKey))
        {
            return;
        }

        try
        {
            SourceFileShredder.OverwriteAndDelete(SourcePath);
            SourceDeleted = true;
        }
        catch (IOException)
        {
            Error = "The file could not be deleted. Delete it yourself and empty the Recycle Bin.";
        }
        catch (UnauthorizedAccessException)
        {
            Error = "You do not have permission to delete that file.";
        }
    }

    [RelayCommand]
    private void Reset()
    {
        _bytes = null;
        _table = null;
        _candidates = [];
        SourcePath = null;
        Summary = null;
        Error = null;
        Mapping.Clear();
        Preview.Clear();
        Warnings.Clear();
        Step = ImportStep.Choose;
    }

    private void ReadTable()
    {
        _table = TableReader.Read(_bytes!, SourcePath!, SelectedSheet);
        var profile = ImportMapper.DetectProfile(_table.Headers);
        DetectedText = profile switch
        {
            BrowserProfile.None => $"{_table.Format} file, {_table.Rows.Count} row(s). Check the column mapping below.",
            BrowserProfile.NxtVault => $"NxtVault CSV export, {_table.Rows.Count} item(s). Item types come from the file.",
            _ => $"{profile} password export, {_table.Rows.Count} row(s).",
        };
        if (profile is not BrowserProfile.None and not BrowserProfile.NxtVault)
        {
            _suppressReload = true;
            TargetType = ItemType.WebLogin;
            _suppressReload = false;
        }

        BuildMapping();
    }

    private void BuildMapping()
    {
        Mapping.Clear();
        var auto = ImportMapper.AutoMap(_table!.Headers, TargetType);
        IReadOnlyList<string> options = ["(not imported)", .. _table.Headers.Select((h, i) => string.IsNullOrWhiteSpace(h) ? $"Column {i + 1}" : h)];
        foreach (var field in ImportFields.For(TargetType))
        {
            Mapping.Add(new MappingRow(field, options, auto[field] ?? -1));
        }
    }

    private void PrepareNonTable()
    {
        var store = _session.Store!;
        if (Kind == ImportKind.SshKey)
        {
            var key = SshKeyParser.Parse(_bytes!, SourcePath!);
            _candidates = [new ImportCandidate(1, key, [])];
            _hosts = [];
            _links = [];
        }
        else
        {
            var entries = SshConfigParser.Parse(_bytes!);
            var keys = store.Items.Where(i => i.Type == ItemType.SshKey)
                .GroupBy(i => i.Payload.Title, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);
            var result = SshConfigParser.ToImport(entries, keys);
            _candidates = [];
            _hosts = result.Hosts;
            _links = result.Links;
            foreach (var warning in result.Warnings)
            {
                Warnings.Add(warning);
            }
        }

        _pendingIds = null;
        Analyze();
    }

    private void Analyze()
    {
        var store = _session.Store!;
        _existing = DuplicateDetector.FindExisting(_candidates, store.Items);
        _repeats = DuplicateDetector.FindRepeatsWithinFile(_candidates);
        Preview.Clear();
        for (var i = 0; i < Math.Min(PreviewCount, _candidates.Count); i++)
        {
            var c = _candidates[i];
            var status = _existing[i] is not null ? "Already in vault" : _repeats.Contains(i) ? "Repeated in file" : "New";
            Preview.Add(new PreviewRow(c.SourceRow, c.Payload.Title, Detail(c.Payload), HasSecret(c.Payload) ? "••••••••" : string.Empty, status));
        }

        foreach (var warning in _candidates.SelectMany(c => c.Warnings).Take(200))
        {
            Warnings.Add(warning);
        }

        if (_hosts.Count > 0)
        {
            Warnings.Add($"{_hosts.Count} host(s) and {_links.Count} link(s) will be created.");
        }

        OnPropertyChanged(nameof(DuplicateCount));
        OnPropertyChanged(nameof(CandidateCount));
        Error = _candidates.Count == 0 && _hosts.Count == 0 ? "Nothing to import." : null;
        Step = ImportStep.Review;
    }

    private static string? Detail(ItemPayload p) => p switch
    {
        WebLogin w => string.Join(" · ", new[] { w.Username, w.Urls.Count > 0 ? w.Urls[0] : null }.Where(s => !string.IsNullOrEmpty(s))),
        ServerLogin s => string.Join(" · ", new[] { s.Username, s.Hostname ?? (s.IpAddresses.Count > 0 ? s.IpAddresses[0].Value : null) }.Where(x => !string.IsNullOrEmpty(x))),
        SshKey k => string.Join(" · ", new[] { k.KeyType, k.Fingerprint }.Where(x => !string.IsNullOrEmpty(x))),
        ApiKey a => a.Service,
        DatabaseCredential d => d.Host,
        _ => null,
    };

    private static bool HasSecret(ItemPayload p) => p switch
    {
        WebLogin w => !string.IsNullOrEmpty(w.Password),
        ServerLogin s => !string.IsNullOrEmpty(s.Password),
        SshKey k => !string.IsNullOrEmpty(k.PrivateKey),
        ApiKey a => !string.IsNullOrEmpty(a.Secret),
        DatabaseCredential d => !string.IsNullOrEmpty(d.Password),
        SecureNote n => !string.IsNullOrEmpty(n.Body),
        _ => false,
    };
}

/// <summary>Encrypted export (default) and plaintext CSV export behind a master-password re-check (PLAN.md §5.4).</summary>
public sealed partial class ExportViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IFileDialogService _files;

    [ObservableProperty]
    private string _exportPassword = string.Empty;

    [ObservableProperty]
    private string _confirmExportPassword = string.Empty;

    [ObservableProperty]
    private string _masterPassword = string.Empty;

    [ObservableProperty]
    private bool _understandsPlaintextRisk;

    [ObservableProperty]
    private string? _status;

    public ExportViewModel(VaultSessionService session, IFileDialogService files)
    {
        _session = session;
        _files = files;
    }

    [RelayCommand]
    private async Task ExportEncryptedAsync()
    {
        var store = _session.Store ?? throw new InvalidOperationException("The vault is locked.");
        if (ExportPassword.Length == 0 || ExportPassword != ConfirmExportPassword)
        {
            Status = "The export passwords do not match.";
            return;
        }

        if (Vault.Core.Generation.PasswordStrength.Estimate(ExportPassword).Level < Vault.Core.Generation.StrengthLevel.Fair)
        {
            Status = "Choose a stronger export password.";
            return;
        }

        var path = await _files.PickSavePathAsync("vault-export", ".nxtvault", "NxtVault encrypted export").ConfigureAwait(true);
        if (path is null)
        {
            return;
        }

        try
        {
            using var pw = PasswordEncoding.FromChars(ExportPassword);
            var kdf = _session.KdfOverride?.WithNewSalt();
            await Task.Run(() => store.ExportEncrypted(path, pw, kdf)).ConfigureAwait(true);
            Status = $"Encrypted export written: {Path.GetFileName(path)}. It opens only with the export password.";
        }
        catch (IOException)
        {
            Status = "The export could not be written (does the file already exist?).";
        }
        finally
        {
            ExportPassword = ConfirmExportPassword = string.Empty;
        }
    }

    [RelayCommand]
    private async Task ExportPlaintextAsync()
    {
        var store = _session.Store ?? throw new InvalidOperationException("The vault is locked.");
        if (!UnderstandsPlaintextRisk)
        {
            Status = "Confirm that you understand the CSV will not be encrypted.";
            return;
        }

        var verified = _session.VerifyMasterPassword(MasterPassword);
        MasterPassword = string.Empty;
        if (!verified)
        {
            Status = "The master password is wrong.";
            return;
        }

        var path = await _files.PickSavePathAsync("vault-export", ".csv", "CSV (NOT encrypted)").ConfigureAwait(true);
        if (path is null)
        {
            return;
        }

        try
        {
            var (items, _, _) = store.Snapshot();
            await File.WriteAllTextAsync(path, NxtVaultCsv.Export(items), new UTF8Encoding(false)).ConfigureAwait(true);
            Status = $"Exported {items.Count.ToString(CultureInfo.CurrentCulture)} item(s) to {Path.GetFileName(path)}. This file is NOT encrypted: store it safely and delete it when done.";
        }
        catch (IOException)
        {
            Status = "The export could not be written.";
        }
        finally
        {
            UnderstandsPlaintextRisk = false;
        }
    }
}
