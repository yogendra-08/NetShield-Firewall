using System.Windows;
using Microsoft.Win32;
using NetShield.Models;
using NetShield.ViewModels;
using NetShield.Views;

namespace NetShield.Services;

public sealed class DialogService : IDialogService
{
    private readonly IFirewallRuleManager _manager;

    public DialogService(IFirewallRuleManager manager) => _manager = manager;

    public bool Confirm(string title, string message) =>
        MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    public void ShowError(string title, string message) =>
        MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error);

    public string? PickExecutable()
    {
        var dialog = new OpenFileDialog { Filter = "Applications (*.exe)|*.exe", CheckFileExists = true };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }

    public bool ShowRuleEditor(AddRuleMode mode, ManagedFirewallRule? existing = null, string? presetAddress = null)
    {
        var viewModel = new AddRuleViewModel(_manager, this, mode, existing, presetAddress);
        var window = new AddRuleWindow { DataContext = viewModel, Owner = Application.Current?.MainWindow };
        return window.ShowDialog() == true;
    }
}
