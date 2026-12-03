using NetShield.Commands;
using NetShield.Models;
using NetShield.Services;

namespace NetShield.ViewModels;

public sealed class DashboardViewModel : ObservableObject
{
    private readonly IConnectionService _connections;
    private readonly IFirewallStateService _firewall;
    private readonly IDialogService _dialogs;
    private readonly INavigationService _navigation;

    private string _firewallStatusText = "Checking…";
    private string _firewallStatusDetail = string.Empty;
    private StatusLevel _firewallLevel = StatusLevel.Unknown;
    private string _activeConnectionsText = "…";
    private string _activeRulesText = "…";
    private IReadOnlyList<ConnectionRow> _recentConnections = Array.Empty<ConnectionRow>();

    public DashboardViewModel(
        TrafficViewModel traffic,
        IConnectionService connections,
        IFirewallStateService firewall,
        IDialogService dialogs,
        INavigationService navigation)
    {
        Traffic = traffic;
        _connections = connections;
        _firewall = firewall;
        _dialogs = dialogs;
        _navigation = navigation;

        AddRuleCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.General));
        BlockIpCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.BlockIp));
        BlockPortCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.BlockPort));
        ViewLogsCommand = new RelayCommand(() => _navigation.NavigateTo(typeof(LogsViewModel)));

        _connections.Updated += (_, _) => Rebuild();
        _firewall.Changed += (_, _) => Rebuild();
        Rebuild();
    }

    public TrafficViewModel Traffic { get; }

    public string FirewallStatusText { get => _firewallStatusText; private set => SetProperty(ref _firewallStatusText, value); }
    public string FirewallStatusDetail { get => _firewallStatusDetail; private set => SetProperty(ref _firewallStatusDetail, value); }
    public StatusLevel FirewallLevel { get => _firewallLevel; private set => SetProperty(ref _firewallLevel, value); }
    public string ActiveConnectionsText { get => _activeConnectionsText; private set => SetProperty(ref _activeConnectionsText, value); }
    public string ActiveRulesText { get => _activeRulesText; private set => SetProperty(ref _activeRulesText, value); }
    public IReadOnlyList<ConnectionRow> RecentConnections { get => _recentConnections; private set => SetProperty(ref _recentConnections, value); }

    /// <summary>
    /// Windows does not expose a per-connection "dropped by firewall" counter without enabling
    /// firewall audit logging, so NetShield shows this honestly instead of inventing a number.
    /// </summary>
    public string BlockedAttemptsText => "Unavailable";
    public string BlockedAttemptsNote => "Needs Windows firewall audit logging";

    public RelayCommand AddRuleCommand { get; }
    public RelayCommand BlockIpCommand { get; }
    public RelayCommand BlockPortCommand { get; }
    public RelayCommand ViewLogsCommand { get; }

    private void Rebuild()
    {
        var status = _firewall.Status;
        if (status is not null)
        {
            FirewallStatusText = status.Summary;
            FirewallStatusDetail = status.Details;
            FirewallLevel = status.Level;
        }
        ActiveRulesText = _firewall.Rules.Count(r => r.IsEnabled).ToString();

        var snapshot = _connections.Snapshot;
        ActiveConnectionsText = _connections.LastError is not null && snapshot.Count == 0
            ? "Unavailable"
            : snapshot.Count(c => c.State == TcpConnectionState.Established).ToString();

        var rules = _firewall.Rules;
        RecentConnections = snapshot
            .Where(c => c.State == TcpConnectionState.Established)
            .Take(8)
            .Select(c => ConnectionRow.From(c, rules))
            .ToList();
    }
}
