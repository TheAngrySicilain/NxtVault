using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class GeneratorView : UserControl
{
    public GeneratorView(GeneratorViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public GeneratorViewModel ViewModel { get; }
}
