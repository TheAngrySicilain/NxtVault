using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Core;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class VaultView : UserControl
{
    public VaultView(VaultViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        ViewModel.PropertyChanged += OnViewModelChanged;
        Nav.SelectedItem = Nav.MenuItems[0];
        UpdateLayoutForSection();
    }

    public VaultViewModel ViewModel { get; }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(VaultViewModel.Detail))
        {
            DetailHost.Content = ViewFactory.Create(ViewModel.Detail);
            EmptyDetail.Visibility = Ui.Visible(ViewModel.Detail is null);
        }
        else if (e.PropertyName == nameof(VaultViewModel.Section))
        {
            UpdateLayoutForSection();
        }
    }

    private void UpdateLayoutForSection()
    {
        var fullWidth = ViewModel.Section is VaultSection.Hosts or VaultSection.Generator or VaultSection.Settings;
        ListPane.Visibility = Ui.Collapsed(fullWidth);
        ListColumn.Width = fullWidth ? new GridLength(0) : new GridLength(360);
        EmptyDetail.Visibility = Ui.Visible(ViewModel.Detail is null);
    }

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
        {
            ViewModel.Section = VaultSection.Settings;
        }
        else if (args.SelectedItem is NavigationViewItem { Tag: string tag } && Enum.TryParse<VaultSection>(tag, out var section))
        {
            ViewModel.Section = section;
        }
    }

    private void OnNavItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (args.InvokedItemContainer is NavigationViewItem { Tag: "Lock" })
        {
            ViewModel.LockCommand.Execute(null);
        }
    }

    private void OnItemSelected(object sender, SelectionChangedEventArgs e) =>
        ViewModel.SelectedItem = ItemList.SelectedItem as ItemSummary;

    private void OnEnvironmentChanged(object sender, SelectionChangedEventArgs e) =>
        ViewModel.EnvironmentFilter = (sender as ComboBox)?.SelectedItem as string;

    private void OnNewItem(object sender, RoutedEventArgs e)
    {
        if (sender is MenuFlyoutItem { Tag: string tag } && Enum.TryParse<ItemType>(tag, out var type))
        {
            ItemList.SelectedItem = null;
            ViewModel.NewItemCommand.Execute(type);
        }
    }
}
