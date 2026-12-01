using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Vault.Presentation.ViewModels;
using Windows.System;

namespace Vault.App.Views;

public sealed partial class UnlockView : UserControl
{
    public UnlockView(UnlockViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        Loaded += (_, _) => PasswordInput.Focus(FocusState.Programmatic);
    }

    public UnlockViewModel ViewModel { get; }

    private void OnPasswordKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && ViewModel.UnlockCommand.CanExecute(null))
        {
            // PasswordBox only pushes to the binding on change; make sure the latest value is used.
            ViewModel.Password = PasswordInput.Password;
            ViewModel.UnlockCommand.Execute(null);
            e.Handled = true;
        }
    }
}
