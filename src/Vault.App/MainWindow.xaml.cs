using System.ComponentModel;
using Microsoft.UI.Xaml;
using Vault.App.Views;
using Vault.Presentation.ViewModels;

namespace Vault.App;

public sealed partial class MainWindow : Window
{
    private ShellViewModel? _shell;

    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1200, 800));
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
}
