using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class ItemEditorView : UserControl, INotifyPropertyChanged
{
    public ItemEditorView(ItemEditorViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        foreach (var field in viewModel.Fields)
        {
            FieldsPanel.Children.Add(FieldEditors.Build(
                field,
                f => ViewModel.CopyCommand.Execute(f),
                f => ViewModel.GenerateCommand.Execute(f)));
        }

        ViewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(ItemEditorViewModel.IsTrashed) or nameof(ItemEditorViewModel.IsNew))
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CanTrash)));
            }
        };
        LinkedHostsPanel.Visibility = Ui.Collapsed(viewModel.IsNew);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ItemEditorViewModel ViewModel { get; }

    public bool CanTrash => !ViewModel.IsNew && !ViewModel.IsTrashed;

    private void OnCopyLinkedSsh(object sender, RoutedEventArgs e) =>
        ViewModel.CopySshCommand.Execute((sender as FrameworkElement)?.Tag as string);

    private async void OnPurge(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Delete permanently?",
            Content = "This item will be removed from the vault and cannot be recovered (except from an older backup).",
            PrimaryButtonText = "Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            ViewModel.PurgeCommand.Execute(null);
        }
    }
}
