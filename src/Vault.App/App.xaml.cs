using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Vault.App.Platform;
using Vault.Presentation.Services;
using Vault.Presentation.ViewModels;

namespace Vault.App;

public partial class App : Application
{
    private MainWindow? _window;
    private IdleMonitor? _idle;
    private ShellViewModel? _shell;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            // Fail closed: lock before anything else happens. Never surface exception text (may hold data).
            _shell?.Lock();
            e.Handled = false;
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        var dispatcher = DispatcherQueue.GetForCurrentThread();
        _window = new MainWindow();

        var session = new VaultSessionService(
            new JsonSettingsStore(),
            new DpapiSecretKeyStore(),
            new JsonThrottleStore(),
            new WindowsHelloService(),
            new CredentialSessionSecretStore(),
            TimeProvider.System);
        UpdateHosting.Configure(session);
        var clipboard = new ClipboardService(dispatcher);
        var files = new FileDialogService(_window);
        _shell = new ShellViewModel(session, clipboard, files);

        _window.Initialize(_shell);
        ScreenCapture.Exclude(_window);
        _idle = new IdleMonitor(dispatcher, _window.AppWindow, _shell.OnIdleSample);
        var ipc = IpcHosting.TryStart(session, _window, dispatcher, out _);
        _window.Closed += (_, _) =>
        {
            _idle.Stop();
            _shell.Lock();
            ipc?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        };

        _shell.Start();
        _window.Activate();
        _ = UpdateHosting.CheckAtStartupAsync(session, _window);
    }
}
