using System.Collections.Specialized;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class HostsView : UserControl
{
    public HostsView(HostsViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        ViewModel.Fields.CollectionChanged += OnFieldsChanged;
        ViewModel.Refresh();
        RebuildFields();
    }

    public HostsViewModel ViewModel { get; }

    private void OnFieldsChanged(object? sender, NotifyCollectionChangedEventArgs e) => RebuildFields();

    private void RebuildFields()
    {
        FieldsPanel.Children.Clear();
        foreach (var field in ViewModel.Fields)
        {
            FieldsPanel.Children.Add(FieldEditors.Build(field, copy: null, generate: null));
        }

        Bindings.Update();
    }

    private void OnHostSelected(object sender, SelectionChangedEventArgs e) =>
        ViewModel.SelectedHost = HostList.SelectedItem as HostSummary;

    private void OnCandidateChanged(object sender, SelectionChangedEventArgs e) =>
        ViewModel.LinkItem = CandidateBox.SelectedItem as LinkCandidate;

    private void OnCopySsh(object sender, RoutedEventArgs e) =>
        ViewModel.CopySshCommand.Execute((sender as FrameworkElement)?.Tag as string);

    private void OnUnlink(object sender, RoutedEventArgs e) =>
        ViewModel.RemoveLinkCommand.Execute((sender as FrameworkElement)?.Tag as HostLinkView);
}
