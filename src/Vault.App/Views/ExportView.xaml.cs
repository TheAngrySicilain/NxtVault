using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class ExportView : UserControl
{
    public ExportView(ExportViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ExportViewModel ViewModel { get; }
}
