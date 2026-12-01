using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Core.Crypto;
using Vault.Ipc;
using Vault.Ipc.Windows;
using Vault.Presentation.Services;

namespace Vault.App.Platform;

/// <summary>
/// Pairing keys, each DPAPI-protected (CurrentUser, pairing id as entropy) in
/// %LOCALAPPDATA%\NxtVault\pairings.json. The file itself holds no usable secret for anyone else.
/// </summary>
internal sealed class DpapiPairingStore : IPairingStore
{
    private readonly string _path = Path.Combine(AppPaths.Ensure(), "pairings.json");
    private readonly Lock _gate = new();

    public SecretBuffer? Load(ReadOnlySpan<byte> pairingId)
    {
        var id = Convert.ToBase64String(pairingId);
        lock (_gate)
        {
            var record = Read().FirstOrDefault(r => r.Id == id);
            if (record is null)
            {
                return null;
            }

            byte[]? plain = null;
            try
            {
                plain = ProtectedData.Unprotect(Convert.FromBase64String(record.Key), Convert.FromBase64String(id), DataProtectionScope.CurrentUser);
                return plain.Length == 32 ? SecretBuffer.CopyOf(plain) : null;
            }
            catch (CryptographicException)
            {
                return null;
            }
            finally
            {
                if (plain is not null)
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
        }
    }

    public void Save(ReadOnlySpan<byte> pairingId, SecretBuffer pairingKey)
    {
        var id = Convert.ToBase64String(pairingId);
        var plain = pairingKey.ReadOnlySpan.ToArray();
        try
        {
            var protectedKey = ProtectedData.Protect(plain, pairingId.ToArray(), DataProtectionScope.CurrentUser);
            lock (_gate)
            {
                var records = Read().Where(r => r.Id != id).ToList();
                records.Add(new Record(id, Convert.ToBase64String(protectedKey), DateTimeOffset.UtcNow));
                Write(records);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Delete(ReadOnlySpan<byte> pairingId)
    {
        var id = Convert.ToBase64String(pairingId);
        lock (_gate)
        {
            Write(Read().Where(r => r.Id != id).ToList());
        }
    }

    public IReadOnlyList<PairingInfo> List()
    {
        lock (_gate)
        {
            return [.. Read().Select(r => new PairingInfo(r.Id, r.Created))];
        }
    }

    private List<Record> Read()
    {
        try
        {
            return File.Exists(_path) && new FileInfo(_path).Length < 256 * 1024
                ? JsonSerializer.Deserialize<List<Record>>(File.ReadAllText(_path)) ?? []
                : [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private void Write(List<Record> records)
    {
        File.WriteAllText(_path + ".tmp", JsonSerializer.Serialize(records));
        File.Move(_path + ".tmp", _path, overwrite: true);
    }

    private sealed record Record(string Id, string Key, DateTimeOffset Created);
}

/// <summary>Shows the 6-word pairing code in the app; the user must confirm it matches the browser.</summary>
internal sealed class DialogPairingApprover(Window window, DispatcherQueue dispatcher) : IPairingApprover
{
    public Task<bool> ApproveAsync(string code, CancellationToken cancellationToken)
    {
        var result = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        dispatcher.TryEnqueue(async () =>
        {
            var dialog = new ContentDialog
            {
                XamlRoot = window.Content.XamlRoot,
                Title = "Pair a browser extension?",
                Content = new StackPanel
                {
                    Spacing = 12,
                    Children =
                    {
                        new TextBlock { Text = "A browser extension wants to connect to NxtVault. Only continue if you just started pairing in your browser and it shows exactly these words:", TextWrapping = TextWrapping.Wrap },
                        new TextBlock { Text = code, FontSize = 22, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), TextWrapping = TextWrapping.Wrap },
                    },
                },
                PrimaryButtonText = "The words match",
                CloseButtonText = "Reject",
                DefaultButton = ContentDialogButton.Close,
            };
            using var registration = cancellationToken.Register(() => dispatcher.TryEnqueue(dialog.Hide));
            try
            {
                result.TrySetResult(await dialog.ShowAsync() == ContentDialogResult.Primary && !cancellationToken.IsCancellationRequested);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                result.TrySetResult(false); // another dialog is open
            }
        });
        return result.Task;
    }
}

/// <summary>Starts the named-pipe IPC server for the native host.</summary>
internal static class IpcHosting
{
    public static PipeServer? TryStart(VaultSessionService session, Window window, DispatcherQueue dispatcher, out IPairingStore pairings)
    {
        pairings = new DpapiPairingStore();
        session.Pairings = pairings;
        var backend = new SessionIpcBackend(session, work => Dispatch(dispatcher, work));
        var approver = new DialogPairingApprover(window, dispatcher);
        var gate = new PairingGate(TimeProvider.System);
        var store = pairings;
        var expectedHost = Path.Combine(AppContext.BaseDirectory, "VaultHost.exe");
        PipeServer? server = new PipeServer(
            PipeNames.ForCurrentUser(),
            clientPath => ProcessIdentity.IsTrustedPeer(clientPath, expectedHost, Environment.ProcessPath!),
            (stream, token) => new IpcConnection(new StreamFrameTransport(stream), backend, store, approver, gate).RunAsync(token));
        try
        {
            server.Start();
            var started = server;
            server = null; // ownership passes to the caller
            return started;
        }
        catch (PipeOwnershipException)
        {
            // Another process owns the pipe (second app instance, or squatting): browser integration stays off.
            return null;
        }
        finally
        {
            server?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static Task<object?> Dispatch(DispatcherQueue dispatcher, Func<object?> work)
    {
        var result = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!dispatcher.TryEnqueue(() =>
        {
            try
            {
                result.TrySetResult(work());
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                result.TrySetException(ex);
            }
        }))
        {
            result.TrySetException(new InvalidOperationException("The app is shutting down."));
        }

        return result.Task;
    }
}
