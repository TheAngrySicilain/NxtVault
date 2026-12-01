using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class SettingsView : UserControl
{
    private bool _loaded;

    public SettingsView(SettingsViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        Loaded += (_, _) => _loaded = true;
        ViewModel.RefreshPairings();
    }

    public SettingsViewModel ViewModel { get; }

    private void OnUnpair(object sender, RoutedEventArgs e) =>
        ViewModel.RevokePairingCommand.Execute((sender as FrameworkElement)?.Tag as Vault.Ipc.PairingInfo);

    private void OnHelloToggled(object sender, RoutedEventArgs e)
    {
        // Ignore the initial state push from binding; act only on user toggles.
        if (_loaded && sender is ToggleSwitch toggle && ViewModel.ToggleHelloCommand.CanExecute(null))
        {
            ViewModel.HelloEnabled = toggle.IsOn;
            ViewModel.ToggleHelloCommand.Execute(null);
        }
    }
}
