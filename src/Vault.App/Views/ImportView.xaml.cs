using Microsoft.UI.Xaml.Controls;
using Vault.Core;
using Vault.Import;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class ImportView : UserControl
{
    public ImportView(ImportViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        TypeBox.SelectedItem = ViewModel.TargetType;
        ViewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(ImportViewModel.TargetType) && !Equals(TypeBox.SelectedItem, ViewModel.TargetType))
            {
                TypeBox.SelectedItem = ViewModel.TargetType;
            }
        };
        ViewModel.Sheets.CollectionChanged += (_, _) => Bindings.Update();
    }

    public ImportViewModel ViewModel { get; }

    public bool HasSheets => ViewModel.Sheets.Count > 0;

    private void OnTypeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TypeBox.SelectedItem is ItemType type)
        {
            ViewModel.TargetType = type;
        }
    }

    private void OnDuplicateChoice(object sender, SelectionChangedEventArgs e) =>
        ViewModel.DuplicateAction = DuplicateChoice.SelectedIndex switch
        {
            1 => DuplicateAction.Merge,
            2 => DuplicateAction.KeepBoth,
            _ => DuplicateAction.Skip,
        };
}
