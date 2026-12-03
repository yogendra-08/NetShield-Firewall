using System.Windows;
using NetShield.Commands;
using NetShield.Services;
using NetShield.Utilities;

namespace NetShield.ViewModels;

public sealed class SettingsViewModel : ObservableObject
{
    private readonly IFirewallStateService _firewall;
    private string _firewallSummary = "Checking…";

    public SettingsViewModel(IFirewallStateService firewall, IDatabaseService database)
    {
        _firewall = firewall;
        DatabasePath = database.DatabasePath;
        _firewall.Changed += (_, _) => FirewallSummary = Describe();
        FirewallSummary = Describe();
        RestartAsAdminCommand = new RelayCommand(RestartElevated, () => !IsElevated);
    }

    public bool IsElevated => ElevationHelper.IsElevated;
    public string PrivilegeText => IsElevated
        ? "Running as administrator: NetShield can create, change and delete its firewall rules."
        : "Running without administrator rights: you can view status, connections and rules, but changing rules requires elevation.";
    public string DatabasePath { get; }
    public string Version { get; } = typeof(SettingsViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    public string FirewallSummary { get => _firewallSummary; private set => SetProperty(ref _firewallSummary, value); }
    public RelayCommand RestartAsAdminCommand { get; }

    private string Describe() => _firewall.Status is null ? "Checking…" : $"{_firewall.Status.Summary} — {_firewall.Status.Details}";

    private static void RestartElevated()
    {
        if (ElevationHelper.TryRestartElevated())
            Application.Current.Shutdown();
    }
}
