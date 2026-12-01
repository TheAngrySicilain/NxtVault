using System.ComponentModel;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Vault.Presentation.ViewModels;

namespace Vault.App.Views;

/// <summary>Functions for x:Bind.</summary>
public static class Ui
{
    public static Visibility Visible(bool value) => value ? Visibility.Visible : Visibility.Collapsed;

    public static Visibility Collapsed(bool value) => value ? Visibility.Collapsed : Visibility.Visible;

    public static Visibility VisibleIfText(string? value) => string.IsNullOrEmpty(value) ? Visibility.Collapsed : Visibility.Visible;

    public static bool HasText(string? value) => !string.IsNullOrEmpty(value);

    public static bool Not(bool value) => !value;

    public static Visibility VisibleIfStep(ImportStep current, ImportStep wanted) => Visible(current == wanted);
}

internal static class ViewFactory
{
    public static UIElement? Create(object? viewModel) => viewModel switch
    {
        SetupViewModel vm => new SetupView(vm),
        UnlockViewModel vm => new UnlockView(vm),
        VaultViewModel vm => new VaultView(vm),
        ItemEditorViewModel vm => new ItemEditorView(vm),
        HostsViewModel vm => new HostsView(vm),
        GeneratorViewModel vm => new GeneratorView(vm),
        SettingsViewModel vm => new SettingsView(vm),
        ImportViewModel vm => new ImportView(vm),
        ExportViewModel vm => new ExportView(vm),
        _ => null,
    };
}

/// <summary>
/// Builds editors for <see cref="FieldViewModel"/>s in code with explicit two-way sync (no
/// reflection binding). Secret fields are masked until revealed; spell check and text prediction
/// are off everywhere so values never reach input dictionaries.
/// </summary>
internal static class FieldEditors
{
    private static readonly FontFamily s_mono = new("Cascadia Mono, Consolas");

    public static UIElement Build(FieldViewModel field, Action<FieldViewModel>? copy, Action<FieldViewModel>? generate)
    {
        var panel = new StackPanel { Spacing = 4, Margin = new Thickness(0, 0, 0, 12) };
        panel.Children.Add(new TextBlock { Text = field.Label, Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"] });

        var row = new Grid { ColumnSpacing = 6 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.Children.Add(Editor(field));

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, VerticalAlignment = VerticalAlignment.Top };
        Grid.SetColumn(buttons, 1);
        if (field.IsSecret)
        {
            var reveal = IconButton("", "Show or hide");
            reveal.Click += (_, _) => field.IsRevealed = !field.IsRevealed;
            buttons.Children.Add(reveal);
        }

        if (generate is not null && field.CanGenerate)
        {
            var gen = IconButton("", "Generate a strong password");
            gen.Click += (_, _) => generate(field);
            buttons.Children.Add(gen);
        }

        if (copy is not null)
        {
            var copyButton = IconButton("", field.IsSecret ? "Copy (clears automatically)" : "Copy");
            copyButton.Click += (_, _) => copy(field);
            buttons.Children.Add(copyButton);
        }

        row.Children.Add(buttons);
        panel.Children.Add(row);

        if (field.Hint is { } hint)
        {
            panel.Children.Add(new TextBlock { Text = hint, Opacity = 0.7, FontSize = 12, TextWrapping = TextWrapping.Wrap });
        }

        var error = new TextBlock { Foreground = new SolidColorBrush(Colors.IndianRed), TextWrapping = TextWrapping.Wrap };
        void UpdateError()
        {
            error.Text = field.Error ?? string.Empty;
            error.Visibility = Ui.VisibleIfText(field.Error);
        }

        UpdateError();
        field.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(FieldViewModel.Error))
            {
                UpdateError();
            }
        };
        panel.Children.Add(error);
        return panel;
    }

    private static FrameworkElement Editor(FieldViewModel field) => field.Kind switch
    {
        FieldKind.Secret => SecretBox(field),
        FieldKind.SecretMultiline => SecretMultiline(field),
        FieldKind.Choice => Choice(field),
        _ => Text(field),
    };

    private static TextBox Text(FieldViewModel field)
    {
        var box = new TextBox
        {
            AcceptsReturn = field.IsMultiline,
            TextWrapping = field.IsMultiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
            MinHeight = field.IsMultiline ? 80 : 0,
            MaxHeight = field.IsMultiline ? 240 : double.PositiveInfinity,
            IsSpellCheckEnabled = false,
            IsTextPredictionEnabled = false,
            FontFamily = field.Kind is FieldKind.IpList or FieldKind.Number ? s_mono : FontFamily.XamlAutoFontFamily,
        };
        Sync(box, field);
        return box;
    }

    private static PasswordBox SecretBox(FieldViewModel field)
    {
        var box = new PasswordBox { Password = field.Value, PasswordRevealMode = PasswordRevealMode.Hidden };
        box.PasswordChanged += (_, _) =>
        {
            if (field.Value != box.Password)
            {
                field.Value = box.Password;
            }
        };
        field.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(FieldViewModel.Value) && box.Password != field.Value)
            {
                box.Password = field.Value;
            }
            else if (e.PropertyName == nameof(FieldViewModel.IsRevealed))
            {
                box.PasswordRevealMode = field.IsRevealed ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
            }
        };
        return box;
    }

    private static Grid SecretMultiline(FieldViewModel field)
    {
        var grid = new Grid();
        var box = Text(field);
        box.FontFamily = s_mono;
        var masked = new TextBlock
        {
            Text = string.IsNullOrEmpty(field.Value) ? "(empty) Reveal to edit" : "••••••••  hidden, use Show to view or edit",
            Opacity = 0.7,
            Margin = new Thickness(0, 6, 0, 6),
        };
        void Update()
        {
            box.Visibility = Ui.Visible(field.IsRevealed);
            masked.Visibility = Ui.Collapsed(field.IsRevealed);
        }

        Update();
        field.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(FieldViewModel.IsRevealed))
            {
                Update();
            }
        };
        grid.Children.Add(box);
        grid.Children.Add(masked);
        return grid;
    }

    private static ComboBox Choice(FieldViewModel field)
    {
        var options = field.Options.ToList();
        if (!string.IsNullOrEmpty(field.Value) && !options.Contains(field.Value))
        {
            options.Add(field.Value);
        }

        var combo = new ComboBox { ItemsSource = options, SelectedItem = field.Value ?? string.Empty, MinWidth = 200 };
        combo.SelectionChanged += (_, _) => field.Value = combo.SelectedItem as string ?? string.Empty;
        return combo;
    }

    private static void Sync(TextBox box, FieldViewModel field)
    {
        box.Text = field.Value;
        box.TextChanged += (_, _) =>
        {
            if (field.Value != box.Text)
            {
                field.Value = box.Text;
            }
        };
        PropertyChangedEventHandler handler = (_, e) =>
        {
            if (e.PropertyName == nameof(FieldViewModel.Value) && box.Text != field.Value)
            {
                box.Text = field.Value;
            }
        };
        field.PropertyChanged += handler;
    }

    private static Button IconButton(string glyph, string tooltip)
    {
        var button = new Button { Content = new FontIcon { Glyph = glyph, FontSize = 14 }, Padding = new Thickness(8, 6, 8, 6) };
        ToolTipService.SetToolTip(button, tooltip);
        return button;
    }
}
