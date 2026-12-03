using NetShield.Models;

namespace NetShield.Services;

/// <summary>A long-running loop started once at application start and stopped through the token.</summary>
public interface IBackgroundMonitor
{
    Task RunAsync(CancellationToken cancellationToken);
}

public interface IFirewallService
{
    bool IsElevated { get; }
    Task<FirewallStatus> GetStatusAsync(CancellationToken ct = default);
    Task<IReadOnlyList<ManagedFirewallRule>> GetManagedRulesAsync(CancellationToken ct = default);
    Task<ManagedFirewallRule> CreateRuleAsync(FirewallRuleRequest request, CancellationToken ct = default);
    Task<ManagedFirewallRule> UpdateRuleAsync(string ruleName, FirewallRuleRequest request, CancellationToken ct = default);
    Task SetRuleEnabledAsync(string ruleName, bool enabled, CancellationToken ct = default);
    Task DeleteRuleAsync(string ruleName, CancellationToken ct = default);
}

public interface IFirewallStateService
{
    FirewallStatus? Status { get; }
    IReadOnlyList<ManagedFirewallRule> Rules { get; }
    string? LastError { get; }
    event EventHandler? Changed;
    Task RefreshAsync(CancellationToken ct = default);
}

public interface IFirewallRuleManager
{
    Task<OperationResult> CreateAsync(FirewallRuleRequest request, CancellationToken ct = default);
    Task<OperationResult> UpdateAsync(ManagedFirewallRule existing, FirewallRuleRequest request, CancellationToken ct = default);
    Task<OperationResult> SetEnabledAsync(ManagedFirewallRule rule, bool enabled, CancellationToken ct = default);
    Task<OperationResult> DeleteAsync(ManagedFirewallRule rule, CancellationToken ct = default);
    Task<OperationResult> DeleteAllAsync(CancellationToken ct = default);
}

public interface INetworkMonitorService
{
    event EventHandler<TrafficSample>? SampleCollected;
    ProtocolPacketCounts? ProtocolCounts { get; }
    IReadOnlyList<TrafficSample> GetHistory();
}

public interface IConnectionService
{
    IReadOnlyList<ConnectionInfo> Snapshot { get; }
    string? LastError { get; }
    event EventHandler? Updated;
    Task RefreshAsync(CancellationToken ct = default);
}

public interface ILoggingService
{
    event EventHandler? EntryWritten;
    Task WriteAsync(SecurityEventType type, EventSeverity severity, string message, string? details = null, CancellationToken ct = default);
}

public interface IDatabaseService
{
    string DatabasePath { get; }
    Microsoft.Data.Sqlite.SqliteConnection CreateConnection();
    Task InitializeAsync(CancellationToken ct = default);
}

public interface IDialogService
{
    bool Confirm(string title, string message);
    void ShowError(string title, string message);
    string? PickExecutable();
    bool ShowRuleEditor(AddRuleMode mode, ManagedFirewallRule? existing = null, string? presetAddress = null);
}

public interface INavigationService : System.ComponentModel.INotifyPropertyChanged
{
    ViewModels.ObservableObject? CurrentViewModel { get; }
    void NavigateTo(Type viewModelType);
}
