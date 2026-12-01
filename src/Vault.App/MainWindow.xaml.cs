using System.ComponentModel;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Vault.App.Views;
using Vault.Presentation.ViewModels;
using Windows.UI;

namespace Vault.App;

public sealed partial class MainWindow : Window
{
    private ShellViewModel? _shell;

    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1200, 800));
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "NxtVault.ico"));

        // Draw our own title bar on the Mica backdrop so it matches the app theme (not a white system bar).
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        AppWindow.TitleBar.ButtonBackgroundColor = Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveBackgroundColor = Colors.Transparent;

        RootGrid.ActualThemeChanged += (_, _) => ApplyCaptionColors();
        RootGrid.Loaded += (_, _) =>
        {
            ApplyCaptionColors();
            UpdateInsets();
        };
        AppWindow.Changed += (_, _) => UpdateInsets();
    }

    internal void Initialize(ShellViewModel shell)
    {
        _shell = shell;
        shell.PropertyChanged += OnShellChanged;
    }

    private void OnShellChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ShellViewModel.Current))
        {
            RootHost.Content = ViewFactory.Create(_shell!.Current);
        }
    }

    /// <summary>Caption buttons (min/max/close) follow the theme too.</summary>
    private void ApplyCaptionColors()
    {
        var dark = RootGrid.ActualTheme == ElementTheme.Dark;
        var bar = AppWindow.TitleBar;
        bar.ButtonForegroundColor = dark ? Colors.White : Colors.Black;
        bar.ButtonInactiveForegroundColor = dark ? Color.FromArgb(0xFF, 0x9A, 0x9A, 0x9A) : Color.FromArgb(0xFF, 0x80, 0x80, 0x80);
        bar.ButtonHoverBackgroundColor = dark ? Color.FromArgb(0x18, 0xFF, 0xFF, 0xFF) : Color.FromArgb(0x10, 0x00, 0x00, 0x00);
        bar.ButtonHoverForegroundColor = bar.ButtonForegroundColor;
        bar.ButtonPressedBackgroundColor = dark ? Color.FromArgb(0x28, 0xFF, 0xFF, 0xFF) : Color.FromArgb(0x20, 0x00, 0x00, 0x00);
        bar.ButtonPressedForegroundColor = bar.ButtonForegroundColor;
    }

    /// <summary>Keeps our title content clear of the system caption buttons.</summary>
    private void UpdateInsets()
    {
        var scale = RootGrid.XamlRoot?.RasterizationScale ?? 1.0;
        LeftInset.Width = new GridLength(AppWindow.TitleBar.LeftInset / scale);
        RightInset.Width = new GridLength(AppWindow.TitleBar.RightInset / scale);
    }
}
