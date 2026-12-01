using Microsoft.UI.Xaml.Controls;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

public sealed partial class SetupView : UserControl
{
    public SetupView(SetupViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public SetupViewModel ViewModel { get; }
}
