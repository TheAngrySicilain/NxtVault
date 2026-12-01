using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core;
using Vault.Core.Generation;
using Vault.Presentation.Services;

namespace Vault.Presentation.ViewModels;

public sealed partial class GeneratorViewModel : ObservableObject
{
    private readonly IClipboardService _clipboard;
    private readonly VaultSessionService _session;

    [ObservableProperty]
    private bool _passphraseMode;

    [ObservableProperty]
    private double _length = 24;

    [ObservableProperty]
    private bool _lowercase = true;

    [ObservableProperty]
    private bool _uppercase = true;

    [ObservableProperty]
    private bool _digits = true;

    [ObservableProperty]
    private bool _symbols = true;

    [ObservableProperty]
    private bool _excludeAmbiguous;

    [ObservableProperty]
    private double _wordCount = 6;

    [ObservableProperty]
    private string _separator = "-";

    [ObservableProperty]
    private bool _capitalize;

    [ObservableProperty]
    private bool _includeDigit;

    [ObservableProperty]
    private string _result = string.Empty;

    [ObservableProperty]
    private string? _entropyText;

    public GeneratorViewModel(IClipboardService clipboard, VaultSessionService session)
    {
        _clipboard = clipboard;
        _session = session;
    }

    [RelayCommand]
    private void Generate()
    {
        try
        {
            using var secret = PassphraseMode
                ? PasswordGenerator.GeneratePassphrase(new PassphraseOptions
                {
                    WordCount = (int)WordCount,
                    Separator = string.IsNullOrEmpty(Separator) ? '-' : Separator[0],
                    Capitalize = Capitalize,
                    IncludeDigit = IncludeDigit,
                })
                : PasswordGenerator.Generate(new PasswordOptions
                {
                    Length = (int)Length,
                    Lowercase = Lowercase,
                    Uppercase = Uppercase,
                    Digits = Digits,
                    Symbols = Symbols,
                    ExcludeAmbiguous = ExcludeAmbiguous,
                });
            Result = Encoding.ASCII.GetString(secret.Value.ReadOnlySpan);
            EntropyText = $"≈ {secret.EntropyBits.ToString("0", CultureInfo.CurrentCulture)} bits of entropy";
        }
        catch (ArgumentException)
        {
            Result = string.Empty;
            EntropyText = "Choose at least one character set and a valid length.";
        }
    }

    [RelayCommand]
    private void Copy()
    {
        if (Result.Length > 0)
        {
            _clipboard.CopySecret(Result, TimeSpan.FromSeconds(_session.Settings.ClipboardClearSeconds));
        }
    }
}

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly VaultSessionService _session;

    [ObservableProperty]
    private double _autoLockMinutes;

    [ObservableProperty]
    private double _clipboardClearSeconds;

    [ObservableProperty]
    private bool _lockOnMinimize;

    [ObservableProperty]
    private bool _helloEnabled;

    [ObservableProperty]
    private double _helloMaxAgeDays;

    [ObservableProperty]
    private string _currentPassword = string.Empty;

    [ObservableProperty]
    private string _newPassword = string.Empty;

    [ObservableProperty]
    private string _confirmPassword = string.Empty;

    [ObservableProperty]
    private string? _status;

    [ObservableProperty]
    private string? _secretKeyText;

    [ObservableProperty]
    private bool _checkForUpdates;

    [ObservableProperty]
    private string? _updateStatus;

    public SettingsViewModel(VaultSessionService session)
    {
        _session = session;
        var s = session.Settings;
        _checkForUpdates = s.CheckForUpdates;
        _autoLockMinutes = s.AutoLockMinutes;
        _clipboardClearSeconds = s.ClipboardClearSeconds;
        _lockOnMinimize = s.LockOnMinimize;
        _helloEnabled = s.HelloEnabled;
        _helloMaxAgeDays = s.HelloMaxAgeDays;
    }

    public string? VaultPath => _session.Store?.FilePath;

    /// <summary>Paired browser extensions (IPC_PROTOCOL §4). Ids are shown shortened; they are not secret.</summary>
    public System.Collections.ObjectModel.ObservableCollection<Vault.Ipc.PairingInfo> Pairings { get; } = [];

    public void RefreshPairings()
    {
        Pairings.Clear();
        foreach (var pairing in _session.Pairings?.List() ?? [])
        {
            Pairings.Add(pairing);
        }
    }

    [RelayCommand]
    private void RevokePairing(Vault.Ipc.PairingInfo? pairing)
    {
        if (pairing is null || _session.Pairings is null)
        {
            return;
        }

        _session.Pairings.Delete(Convert.FromBase64String(pairing.PairingId));
        RefreshPairings();
        Status = "The browser extension was unpaired. It must be paired again to fill passwords.";
    }

    [RelayCommand]
    private void SaveSettings()
    {
        _session.SaveSettings(_session.Settings with
        {
            AutoLockMinutes = (int)AutoLockMinutes,
            ClipboardClearSeconds = (int)ClipboardClearSeconds,
            LockOnMinimize = LockOnMinimize,
            HelloMaxAgeDays = (int)HelloMaxAgeDays,
            CheckForUpdates = CheckForUpdates,
        });
        Status = "Settings saved.";
    }

    /// <summary>Manual check. Contacts the network only if the user has turned update checks on.</summary>
    [RelayCommand]
    private async Task CheckUpdatesNowAsync()
    {
        if (_session.Updates is null)
        {
            UpdateStatus = "Update checks are not available in this build.";
            return;
        }

        UpdateStatus = "Checking…";
        var result = await _session.Updates.CheckAsync(_session.AppVersion, CheckForUpdates, CancellationToken.None).ConfigureAwait(true);
        UpdateStatus = DescribeUpdate(result);
    }

    public static string DescribeUpdate(UpdateCheckResult result) => result.Outcome switch
    {
        UpdateCheckOutcome.Disabled => "Turn on update checks first. NxtVault never contacts the network unless you allow it.",
        UpdateCheckOutcome.NotConfigured => "Update checks are not available in this build.",
        UpdateCheckOutcome.UpToDate => "You have the latest version.",
        UpdateCheckOutcome.UpdateAvailable => $"Version {result.Manifest!.Version} is available: {result.Manifest.DownloadUrl}  (SHA-256 {result.Manifest.Sha256}). The installer is signed; download it yourself from that address.",
        _ => "The update check failed (offline, or the update information was not correctly signed).",
    };

    [RelayCommand]
    private async Task ToggleHelloAsync()
    {
        if (HelloEnabled)
        {
            var ok = await _session.EnableHelloAsync().ConfigureAwait(true);
            HelloEnabled = ok;
            Status = ok ? "Windows Hello unlock is on." : "Windows Hello is not available or was cancelled.";
        }
        else
        {
            await _session.DisableHelloAsync().ConfigureAwait(true);
            Status = "Windows Hello unlock is off.";
        }
    }

    [RelayCommand]
    private void ChangePassword()
    {
        if (NewPassword.Length == 0 || NewPassword != ConfirmPassword)
        {
            Status = "The new passwords do not match.";
            return;
        }

        if (PasswordStrength.Estimate(NewPassword).Level < StrengthLevel.Fair)
        {
            Status = "The new password is too weak.";
            return;
        }

        try
        {
            _session.ChangePassword(CurrentPassword, NewPassword);
            Status = "Master password changed. Windows Hello will be set up again at the next unlock.";
        }
        catch (VaultAuthenticationException)
        {
            Status = "The current password is wrong.";
        }
        finally
        {
            CurrentPassword = NewPassword = ConfirmPassword = string.Empty;
        }
    }

    [RelayCommand]
    private void Rekey()
    {
        try
        {
            _session.Rekey(CurrentPassword);
            Status = "The vault key was rotated.";
        }
        catch (VaultAuthenticationException)
        {
            Status = "The current password is wrong.";
        }
        catch (InvalidOperationException)
        {
            Status = "Some records failed to load; restore from a backup before rotating keys.";
        }
        finally
        {
            CurrentPassword = string.Empty;
        }
    }

    [RelayCommand]
    private void BackupNow()
    {
        try
        {
            var path = _session.BackupNow();
            Status = "Backup written: " + Path.GetFileName(path);
        }
        catch (IOException)
        {
            Status = "The backup could not be written.";
        }
    }

    [RelayCommand]
    private void ToggleSecretKey()
    {
        SecretKeyText = SecretKeyText is null ? _session.RevealSecretKeyText() ?? "This vault does not use a Secret Key." : null;
    }
}

public sealed partial class SetupViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IFileDialogService _files;

    [ObservableProperty]
    private string _vaultPath;

    [ObservableProperty]
    private string _password = string.Empty;

    [ObservableProperty]
    private string _confirmPassword = string.Empty;

    [ObservableProperty]
    private bool _useSecretKey = true;

    [ObservableProperty]
    private StrengthLevel _strength;

    [ObservableProperty]
    private string? _strengthText;

    [ObservableProperty]
    private string? _error;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private bool _showRecoverySheet;

    [ObservableProperty]
    private string? _secretKeyText;

    [ObservableProperty]
    private string _confirmLastGroup = string.Empty;

    public SetupViewModel(VaultSessionService session, IFileDialogService files)
    {
        _session = session;
        _files = files;
        _vaultPath = session.Settings.VaultPath
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "NxtVault", "vault.nxtvault");
    }

    public event EventHandler? OpenExistingRequested;

    public event EventHandler? Completed;

    public double StrengthPercent => ((int)Strength + 1) * 20;

    partial void OnPasswordChanged(string value)
    {
        var estimate = PasswordStrength.Estimate(value);
        Strength = estimate.Level;
        StrengthText = value.Length == 0 ? null : $"{estimate.Level} (≈ {estimate.Bits.ToString("0", CultureInfo.CurrentCulture)} bits)";
        OnPropertyChanged(nameof(StrengthPercent));
    }

    [RelayCommand]
    private async Task BrowseAsync()
    {
        var path = await _files.PickNewVaultPathAsync().ConfigureAwait(true);
        if (path is not null)
        {
            VaultPath = path;
        }
    }

    [RelayCommand]
    private void OpenExisting() => OpenExistingRequested?.Invoke(this, EventArgs.Empty);

    [RelayCommand]
    private async Task CreateAsync()
    {
        Error = null;
        if (string.IsNullOrWhiteSpace(VaultPath))
        {
            Error = "Choose where to save the vault.";
            return;
        }

        if (File.Exists(VaultPath))
        {
            Error = "A file already exists there. Choose another name or open it instead.";
            return;
        }

        if (Password != ConfirmPassword)
        {
            Error = "The passwords do not match.";
            return;
        }

        if (Password.Length < 10 || PasswordStrength.Estimate(Password).Level < StrengthLevel.Fair)
        {
            Error = "Choose a stronger master password: at least 10 characters; a passphrase of several random words works well.";
            return;
        }

        IsBusy = true;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(VaultPath))!);
            SecretKeyText = await _session.CreateAsync(VaultPath, Password, UseSecretKey).ConfigureAwait(true);
            Password = ConfirmPassword = string.Empty;
            if (SecretKeyText is null)
            {
                Completed?.Invoke(this, EventArgs.Empty);
            }
            else
            {
                ShowRecoverySheet = true;
            }
        }
        catch (IOException)
        {
            Error = "The vault could not be created at that location.";
        }
        catch (UnauthorizedAccessException)
        {
            Error = "You do not have permission to write there.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>The user must type the last group of the Secret Key to prove they recorded it.</summary>
    [RelayCommand]
    private void FinishRecoverySheet()
    {
        var lastGroup = SecretKeyText?.Split('-')[^1];
        if (lastGroup is null || !string.Equals(ConfirmLastGroup.Trim(), lastGroup, StringComparison.OrdinalIgnoreCase))
        {
            Error = "Type the last five characters of your Secret Key to confirm you wrote it down.";
            return;
        }

        SecretKeyText = null;
        Completed?.Invoke(this, EventArgs.Empty);
    }
}

public sealed partial class UnlockViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IFileDialogService _files;

    [ObservableProperty]
    private string _vaultPath;

    [ObservableProperty]
    private string _password = string.Empty;

    [ObservableProperty]
    private bool _needsSecretKey;

    [ObservableProperty]
    private string _secretKeyText = string.Empty;

    [ObservableProperty]
    private string? _error;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private bool _canUseHello;

    public UnlockViewModel(VaultSessionService session, IFileDialogService files)
    {
        _session = session;
        _files = files;
        _vaultPath = session.Settings.VaultPath ?? string.Empty;
        RefreshVaultInfo();
    }

    public event EventHandler? CreateNewRequested;

    public async Task InitializeAsync()
    {
        CanUseHello = await _session.CanUseHelloAsync(VaultPath).ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task UnlockAsync()
    {
        if (Password.Length == 0)
        {
            Error = "Enter your master password.";
            return;
        }

        IsBusy = true;
        Error = null;
        try
        {
            var result = await _session.UnlockWithPasswordAsync(VaultPath, Password, NeedsSecretKey ? SecretKeyText : null).ConfigureAwait(true);
            Error = Describe(result);
            if (result.Outcome == UnlockOutcome.SecretKeyRequired)
            {
                NeedsSecretKey = true;
            }
        }
        finally
        {
            Password = string.Empty;
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task UnlockWithHelloAsync()
    {
        IsBusy = true;
        Error = null;
        try
        {
            var result = await _session.UnlockWithHelloAsync(VaultPath).ConfigureAwait(true);
            Error = Describe(result);
            if (result.Outcome is UnlockOutcome.HelloExpired or UnlockOutcome.HelloUnavailable)
            {
                CanUseHello = false;
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task ChooseVaultAsync()
    {
        var path = await _files.PickExistingVaultAsync().ConfigureAwait(true);
        if (path is null)
        {
            return;
        }

        VaultPath = path;
        _session.SaveSettings(_session.Settings with { VaultPath = path });
        RefreshVaultInfo();
        await InitializeAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private void CreateNew() => CreateNewRequested?.Invoke(this, EventArgs.Empty);

    private void RefreshVaultInfo()
    {
        var header = VaultSessionService.TryReadHeader(VaultPath);
        NeedsSecretKey = header is not null && _session.NeedsSecretKeyInput(header);
        Error = header is null && VaultPath.Length > 0 ? "This file is not a NxtVault vault, or it is damaged." : null;
    }

    private static string? Describe(UnlockResult result) => result.Outcome switch
    {
        UnlockOutcome.Success => null,
        UnlockOutcome.WrongPassword when result.RetryAfter > TimeSpan.Zero =>
            $"Wrong password or Secret Key. Try again in {Math.Ceiling(result.RetryAfter.TotalSeconds).ToString(CultureInfo.CurrentCulture)} s.",
        UnlockOutcome.WrongPassword => "Wrong password or Secret Key.",
        UnlockOutcome.Throttled => $"Too many attempts. Try again in {Math.Ceiling(result.RetryAfter.TotalSeconds).ToString(CultureInfo.CurrentCulture)} s.",
        UnlockOutcome.SecretKeyRequired => "This vault needs its Secret Key (from your recovery sheet).",
        UnlockOutcome.InvalidFile => "This file is not a NxtVault vault, or it is damaged.",
        UnlockOutcome.FileNotFound => "The vault file was not found.",
        UnlockOutcome.HelloExpired => "Windows Hello unlock has expired. Use your master password.",
        UnlockOutcome.HelloUnavailable => "Windows Hello is not available right now. Use your master password.",
        UnlockOutcome.Cancelled => null,
        _ => "The vault could not be unlocked.",
    };
}

/// <summary>Top-level navigation: setup → unlock → vault, back to unlock on lock.</summary>
public sealed partial class ShellViewModel : ObservableObject
{
    private readonly VaultSessionService _session;
    private readonly IClipboardService _clipboard;
    private readonly IFileDialogService _files;

    [ObservableProperty]
    private ObservableObject? _current;

    public ShellViewModel(VaultSessionService session, IClipboardService clipboard, IFileDialogService files)
    {
        _session = session;
        _clipboard = clipboard;
        _files = files;
        session.Unlocked += (_, _) => Current = new VaultViewModel(_session, _clipboard, _files);
        session.Locked += (_, _) => ShowUnlock();
    }

    public bool IsUnlocked => _session.IsUnlocked;

    public void Start()
    {
        var path = _session.Settings.VaultPath;
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            ShowSetup();
        }
        else
        {
            ShowUnlock();
        }
    }

    /// <summary>Called by the platform idle monitor every couple of seconds.</summary>
    public void OnIdleSample(IdleSample sample)
    {
        if (_session.IsUnlocked && AutoLockPolicy.ShouldLock(sample, _session.Settings))
        {
            _session.Lock();
        }
    }

    public void Lock() => _session.Lock();

    private void ShowSetup()
    {
        var setup = new SetupViewModel(_session, _files);
        setup.OpenExistingRequested += (_, _) => ShowUnlock();
        Current = setup;
    }

    private void ShowUnlock()
    {
        var unlock = new UnlockViewModel(_session, _files);
        unlock.CreateNewRequested += (_, _) => ShowSetup();
        Current = unlock;
        _ = unlock.InitializeAsync();
    }
}
