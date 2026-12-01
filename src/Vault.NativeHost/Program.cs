using System.Runtime.Versioning;
using System.Text.Json;
using Vault.Ipc;
using Vault.Ipc.Windows;

namespace Vault.NativeHost;

/// <summary>
/// Chrome/Edge native messaging host (IPC_PROTOCOL §1–2). Relays length-prefixed frames between
/// the browser (stdin/stdout) and the app's named pipe without interpreting them: everything after
/// the handshake is end-to-end encrypted, so this process only ever sees ciphertext.
/// stdout is the browser channel: nothing else is ever written to it.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var config = HostConfig.Load(AppContext.BaseDirectory);

        // Chrome passes the caller's origin ("chrome-extension://<id>/") as the first argument.
        if (args.Length == 0 || !config.AllowedOrigins.Contains(args[0], StringComparer.Ordinal))
        {
            return 3;
        }

        using var cancel = new CancellationTokenSource();
        await using var pipe = await PipeConnector.ConnectAsync(
            PipeNames.ForCurrentUser(),
            path => ProcessIdentity.IsTrustedPeer(path, config.AppPath, Environment.ProcessPath!),
            TimeSpan.FromSeconds(3),
            cancel.Token).ConfigureAwait(false);
        if (pipe is null)
        {
            // App not running, or the pipe is owned by something that is not NxtVault.
            return 4;
        }

        await using var stdin = Console.OpenStandardInput();
        await using var stdout = Console.OpenStandardOutput();
        return await RelayAsync(stdin, stdout, pipe, cancel).ConfigureAwait(false);
    }

    /// <summary>Copies frames both ways until either side closes or sends something invalid.</summary>
    internal static async Task<int> RelayAsync(Stream browserIn, Stream browserOut, Stream pipe, CancellationTokenSource cancel)
    {
        var toApp = PumpAsync(browserIn, pipe, cancel.Token);
        var toBrowser = PumpAsync(pipe, browserOut, cancel.Token);
        var finished = await Task.WhenAny(toApp, toBrowser).ConfigureAwait(false);
        await cancel.CancelAsync().ConfigureAwait(false);
        try
        {
            await Task.WhenAll(toApp, toBrowser).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (IpcProtocolException)
        {
        }

        return finished.IsCompletedSuccessfully ? 0 : 5;
    }

    private static async Task PumpAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        while (await Framing.ReadAsync(from, cancellationToken).ConfigureAwait(false) is { } frame)
        {
            await Framing.WriteAsync(to, frame, cancellationToken).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// <c>nxtvault-host.json</c> next to the host (written by the installer):
/// <c>{"allowedOrigins": ["chrome-extension://&lt;id&gt;/"], "appPath": "C:\\...\\Vault.App.exe"}</c>.
/// Missing or malformed config means nothing is allowed.
/// </summary>
internal sealed record HostConfig(IReadOnlyList<string> AllowedOrigins, string AppPath)
{
    public const string FileName = "nxtvault-host.json";

    public static HostConfig Load(string directory)
    {
        var defaultApp = Path.Combine(directory, "Vault.App.exe");
        var path = Path.Combine(directory, FileName);
        try
        {
            if (!File.Exists(path) || new FileInfo(path).Length > 16 * 1024)
            {
                return new HostConfig([], defaultApp);
            }

            using var doc = JsonDocument.Parse(File.ReadAllBytes(path), new JsonDocumentOptions { MaxDepth = 3 });
            var origins = doc.RootElement.TryGetProperty("allowedOrigins", out var o) && o.ValueKind == JsonValueKind.Array
                ? o.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString()!)
                    .Where(s => s.StartsWith("chrome-extension://", StringComparison.Ordinal) && s.EndsWith('/') && s.Length < 100)
                    .ToList()
                : [];
            var app = doc.RootElement.TryGetProperty("appPath", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString()! : defaultApp;
            return new HostConfig(origins, app);
        }
        catch (JsonException)
        {
            return new HostConfig([], defaultApp);
        }
        catch (IOException)
        {
            return new HostConfig([], defaultApp);
        }
    }
}
