using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Vault.Ipc.Windows;

/// <summary>
/// The app's named pipe server (IPC_PROTOCOL §2): current-user-only ACL with an explicit deny for
/// network logons, first-instance ownership (fails if another process squats the name), and a
/// client process check before any byte is read.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PipeServer : IAsyncDisposable
{
    public const int MaxConnections = 4;

    private readonly string _pipeName;
    private readonly Func<string?, bool> _isTrustedClient;
    private readonly Func<Stream, CancellationToken, Task> _handler;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _slots = new(MaxConnections - 1);
    private NamedPipeServerStream? _listening;
    private Task? _loop;

    public PipeServer(string pipeName, Func<string?, bool> isTrustedClient, Func<Stream, CancellationToken, Task> handler)
    {
        _pipeName = pipeName;
        _isTrustedClient = isTrustedClient;
        _handler = handler;
    }

    /// <summary>Number of connections refused by the client check (for diagnostics and tests).</summary>
    public int RejectedClients { get; private set; }

    /// <exception cref="PipeOwnershipException">Another process already created the pipe.</exception>
    public void Start()
    {
        // Create the first instance synchronously so squatting is detected at startup.
        _listening = Create(firstInstance: true);
        _loop = Task.Run(() => AcceptLoopAsync(_stop.Token));
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        if (_listening is not null)
        {
            await _listening.DisposeAsync().ConfigureAwait(false);
        }

        _slots.Dispose();
        _stop.Dispose();
    }

    internal static PipeSecurity Security()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(identity.User!, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance | PipeAccessRights.Synchronize, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return security;
    }

    private NamedPipeServerStream Create(bool firstInstance)
    {
        var options = PipeOptions.Asynchronous | PipeOptions.WriteThrough | (firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        try
        {
            return NamedPipeServerStreamAcl.Create(_pipeName, PipeDirection.InOut, MaxConnections, PipeTransmissionMode.Byte, options, Framing.MaxFrameBytes + 4, Framing.MaxFrameBytes + 4, Security());
        }
        catch (UnauthorizedAccessException ex) when (firstInstance)
        {
            throw new PipeOwnershipException("Another process already owns the NxtVault pipe.", ex);
        }
        catch (IOException ex) when (firstInstance)
        {
            throw new PipeOwnershipException("Another process already owns the NxtVault pipe.", ex);
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        var handlers = new List<Task>();
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                _listening ??= Create(firstInstance: false);
                try
                {
                    await _listening.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                var pipe = _listening;
                _listening = null;
                if (!_isTrustedClient(ProcessIdentity.ClientImagePath(pipe)))
                {
                    RejectedClients++;
                    await pipe.DisposeAsync().ConfigureAwait(false);
                    continue;
                }

                await _slots.WaitAsync(cancellationToken).ConfigureAwait(false);
                handlers.RemoveAll(t => t.IsCompleted);
                handlers.Add(HandleAsync(pipe, cancellationToken));
            }
        }
        finally
        {
            await Task.WhenAll(handlers).ConfigureAwait(false);
        }
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                await _handler(pipe, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (IOException)
        {
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _slots.Release();
        }
    }
}

/// <summary>The native host's side: connect, then verify the server is the expected app executable.</summary>
[SupportedOSPlatform("windows")]
public static class PipeConnector
{
    public static async Task<NamedPipeClientStream?> ConnectAsync(string pipeName, Func<string?, bool> isTrustedServer, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.WriteThrough, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(timeout, cancellationToken).ConfigureAwait(false);
            if (!isTrustedServer(ProcessIdentity.ServerImagePath(pipe)))
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            return pipe;
        }
        catch (TimeoutException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
        catch (IOException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
    }
}
