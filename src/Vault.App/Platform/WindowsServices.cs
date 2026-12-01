using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Vault.Presentation.Services;
using Windows.ApplicationModel.DataTransfer;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;
using Windows.Storage.Pickers;

namespace Vault.App.Platform;

/// <summary>
/// Clipboard that never lands in clipboard history or cloud clipboard (PLAN.md §2.3). Secrets are
/// cleared after a timeout, but only if the clipboard still holds what we put there (compared by hash).
/// </summary>
internal sealed class ClipboardService(DispatcherQueue dispatcher) : IClipboardService
{
    private byte[]? _ownedHash;
    private int _generation;

    public void CopySecret(string text, TimeSpan clearAfter)
    {
        Set(text);
        _ownedHash = Hash(text);
        var generation = Interlocked.Increment(ref _generation);
        _ = ClearLaterAsync(clearAfter, generation);
    }

    public void CopyText(string text)
    {
        Set(text);
        _ownedHash = null;
        Interlocked.Increment(ref _generation);
    }

    private static void Set(string text)
    {
        var package = new DataPackage { RequestedOperation = DataPackageOperation.Copy };
        package.SetText(text);
        Clipboard.SetContentWithOptions(package, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
        Clipboard.Flush();
    }

    private async Task ClearLaterAsync(TimeSpan delay, int generation)
    {
        await Task.Delay(delay).ConfigureAwait(false);

        dispatcher.TryEnqueue(async () =>
        {
            // A newer copy superseded this one; its own timer will handle clearing.
            if (generation != Volatile.Read(ref _generation) || _ownedHash is null)
            {
                return;
            }

            try
            {
                var content = Clipboard.GetContent();
                if (content.Contains(StandardDataFormats.Text))
                {
                    var current = await content.GetTextAsync();
                    if (CryptographicOperations.FixedTimeEquals(Hash(current), _ownedHash))
                    {
                        Clipboard.Clear();
                    }
                }
            }
            catch (COMException)
            {
                // Another app holds the clipboard; leave it alone rather than retry forever.
            }

            _ownedHash = null;
        });
    }

    private static byte[] Hash(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));
}

/// <summary>Windows Hello via KeyCredentialManager: one TPM-backed key per vault.</summary>
internal sealed class WindowsHelloService : IWindowsHelloService
{
    public async Task<bool> IsAvailableAsync()
    {
        try
        {
            return await KeyCredentialManager.IsSupportedAsync();
        }
        catch (COMException)
        {
            return false;
        }
    }

    public async Task<byte[]?> SignAsync(Guid vaultId, byte[] challenge, bool createIfMissing)
    {
        try
        {
            var name = Name(vaultId);
            var retrieval = createIfMissing
                ? await KeyCredentialManager.RequestCreateAsync(name, KeyCredentialCreationOption.ReplaceExisting)
                : await KeyCredentialManager.OpenAsync(name);
            if (retrieval.Status != KeyCredentialStatus.Success)
            {
                return null;
            }

            var signed = await retrieval.Credential.RequestSignAsync(CryptographicBuffer.CreateFromByteArray(challenge));
            if (signed.Status != KeyCredentialStatus.Success)
            {
                return null;
            }

            CryptographicBuffer.CopyToByteArray(signed.Result, out var signature);
            return signature;
        }
        catch (COMException)
        {
            return null;
        }
    }

    public async Task DeleteAsync(Guid vaultId)
    {
        try
        {
            await KeyCredentialManager.DeleteAsync(Name(vaultId));
        }
        catch (COMException)
        {
            // Not present.
        }
        catch (FileNotFoundException)
        {
        }
    }

    private static string Name(Guid vaultId) => "NxtVault." + vaultId.ToString("N");
}

internal sealed class FileDialogService(Window window) : IFileDialogService
{
    public async Task<string?> PickNewVaultPathAsync()
    {
        var picker = new FileSavePicker { SuggestedFileName = "vault", SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        picker.FileTypeChoices.Add("NxtVault vault", [".nxtvault"]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        var file = await picker.PickSaveFileAsync();
        if (file is null)
        {
            return null;
        }

        // The picker creates an empty placeholder file; the vault must be created fresh.
        if (new FileInfo(file.Path).Length == 0)
        {
            File.Delete(file.Path);
        }

        return file.Path;
    }

    public async Task<string?> PickImportFileAsync()
    {
        var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        foreach (var extension in new[] { ".csv", ".tsv", ".txt", ".xlsx", ".xlsm", ".nxtvault", ".pub", ".ppk", ".pem", ".key", ".conf", "*" })
        {
            picker.FileTypeFilter.Add(extension);
        }

        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        var file = await picker.PickSingleFileAsync();
        return file?.Path;
    }

    public async Task<string?> PickSavePathAsync(string suggestedName, string extension, string description)
    {
        var picker = new FileSavePicker { SuggestedFileName = suggestedName, SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        picker.FileTypeChoices.Add(description, [extension]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        var file = await picker.PickSaveFileAsync();
        if (file is null)
        {
            return null;
        }

        // The picker creates an empty placeholder; exports must create the file themselves.
        if (new FileInfo(file.Path).Length == 0)
        {
            File.Delete(file.Path);
        }

        return file.Path;
    }

    public async Task<string?> PickExistingVaultAsync()
    {
        var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        picker.FileTypeFilter.Add(".nxtvault");
        picker.FileTypeFilter.Add(".nxtbak");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        var file = await picker.PickSingleFileAsync();
        return file?.Path;
    }
}

/// <summary>
/// Samples idle time, workstation lock and minimize state every 2 seconds and reports to the shell
/// (PLAN.md §2.3). A large gap between samples means the machine slept.
/// </summary>
internal sealed class IdleMonitor
{
    private const int WtsSessionInfoEx = 25;
    private const int WtsCurrentSession = -1;

    private readonly DispatcherQueueTimer _timer;
    private readonly AppWindow _appWindow;
    private readonly Action<IdleSample> _onSample;
    private DateTimeOffset _last = DateTimeOffset.UtcNow;

    public IdleMonitor(DispatcherQueue dispatcher, AppWindow appWindow, Action<IdleSample> onSample)
    {
        _appWindow = appWindow;
        _onSample = onSample;
        _timer = dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(2);
        _timer.Tick += (_, _) => Sample();
        _timer.Start();
    }

    public void Stop() => _timer.Stop();

    private void Sample()
    {
        var now = DateTimeOffset.UtcNow;
        var gap = now - _last;
        _last = now;
        var minimized = _appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized };
        _onSample(new IdleSample(SystemIdle(), IsWorkstationLocked(), minimized, gap));
    }

    private static TimeSpan SystemIdle()
    {
        var info = new NativeMethods.LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<NativeMethods.LASTINPUTINFO>() };
        if (!NativeMethods.GetLastInputInfo(ref info))
        {
            return TimeSpan.Zero;
        }

        var idleMs = unchecked((uint)Environment.TickCount - info.dwTime);
        return TimeSpan.FromMilliseconds(idleMs);
    }

    private static bool IsWorkstationLocked()
    {
        if (!NativeMethods.WTSQuerySessionInformationW(IntPtr.Zero, WtsCurrentSession, WtsSessionInfoEx, out var buffer, out var bytes))
        {
            return false;
        }

        try
        {
            var info = new byte[Math.Clamp(bytes, 0, 64)];
            Marshal.Copy(buffer, info, 0, info.Length);
            return WtsSessionInfo.IsLocked(info);
        }
        finally
        {
            NativeMethods.WTSFreeMemory(buffer);
        }
    }
}

internal static class ScreenCapture
{
    /// <summary>Excludes the window from screenshots, screen recording and screen sharing (Windows 10 2004+).</summary>
    public static void Exclude(Window window)
    {
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        NativeMethods.SetWindowDisplayAffinity(hwnd, NativeMethods.WDA_EXCLUDEFROMCAPTURE);
    }
}
