using System.Windows;
using NetShield.ViewModels;

namespace NetShield.Views;

public partial class AddRuleWindow : Window
{
    public AddRuleWindow()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is AddRuleViewModel old) old.CloseRequested -= OnCloseRequested;
            if (e.NewValue is AddRuleViewModel current) current.CloseRequested += OnCloseRequested;
        };
    }

    private void OnCloseRequested(object? sender, bool accepted) => DialogResult = accepted;
}
