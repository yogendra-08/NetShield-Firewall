using System.IO;
using Microsoft.Extensions.Logging;
using NetShield.Models;

namespace NetShield.Services;

/// <summary>
/// Application-level orchestration: validate -> execute against Windows -> verify (inside IFirewallService)
/// -> write audit log -> refresh state. ViewModels only ever talk to this class for rule changes.
/// </summary>
public sealed class FirewallRuleManager : IFirewallRuleManager
{
    private readonly IFirewallService _firewall;
    private readonly IFirewallStateService _state;
    private readonly ILoggingService _audit;
    private readonly ILogger<FirewallRuleManager> _logger;

    public FirewallRuleManager(IFirewallService firewall, IFirewallStateService state, ILoggingService audit, ILogger<FirewallRuleManager> logger)
    {
        _firewall = firewall;
        _state = state;
        _audit = audit;
        _logger = logger;
    }

    public async Task<OperationResult> CreateAsync(FirewallRuleRequest request, CancellationToken ct = default)
    {
        try
        {
            var rule = await _firewall.CreateRuleAsync(request, ct).ConfigureAwait(false);
            await _audit.WriteAsync(EventTypeFor(rule), EventSeverity.Info, $"Created {Describe(rule)}", rule.Name, ct).ConfigureAwait(false);
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return OperationResult.Success($"Created {Describe(rule)}.", rule);
        }
        catch (FirewallOperationException ex)
        {
            return await FailAsync("create the rule", ex, ct).ConfigureAwait(false);
        }
    }

    public async Task<OperationResult> UpdateAsync(ManagedFirewallRule existing, FirewallRuleRequest request, CancellationToken ct = default)
    {
        try
        {
            var rule = await _firewall.UpdateRuleAsync(existing.Name, request, ct).ConfigureAwait(false);
            await _audit.WriteAsync(SecurityEventType.FirewallRuleUpdated, EventSeverity.Info,
                $"Updated rule to {Describe(rule)}", $"{existing.Name} → {rule.Name}", ct).ConfigureAwait(false);
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return OperationResult.Success($"Updated {Describe(rule)}.", rule);
        }
        catch (FirewallOperationException ex)
        {
            return await FailAsync("update the rule", ex, ct).ConfigureAwait(false);
        }
    }

    public async Task<OperationResult> SetEnabledAsync(ManagedFirewallRule rule, bool enabled, CancellationToken ct = default)
    {
        try
        {
            await _firewall.SetRuleEnabledAsync(rule.Name, enabled, ct).ConfigureAwait(false);
            await _audit.WriteAsync(SecurityEventType.FirewallRuleEnabledChanged, EventSeverity.Info,
                $"{(enabled ? "Enabled" : "Disabled")} {Describe(rule)}", rule.Name, ct).ConfigureAwait(false);
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return OperationResult.Success($"{(enabled ? "Enabled" : "Disabled")} {Describe(rule)}.");
        }
        catch (FirewallOperationException ex)
        {
            return await FailAsync("change the rule", ex, ct).ConfigureAwait(false);
        }
    }

    public async Task<OperationResult> DeleteAsync(ManagedFirewallRule rule, CancellationToken ct = default)
    {
        try
        {
            await _firewall.DeleteRuleAsync(rule.Name, ct).ConfigureAwait(false);
            await _audit.WriteAsync(SecurityEventType.FirewallRuleDeleted, EventSeverity.Info,
                $"Deleted {Describe(rule)}", rule.Name, ct).ConfigureAwait(false);
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return OperationResult.Success($"Deleted {Describe(rule)}.");
        }
        catch (FirewallOperationException ex)
        {
            return await FailAsync("delete the rule", ex, ct).ConfigureAwait(false);
        }
    }

    public async Task<OperationResult> DeleteAllAsync(CancellationToken ct = default)
    {
        try
        {
            var rules = await _firewall.GetManagedRulesAsync(ct).ConfigureAwait(false);
            var deleted = 0;
            foreach (var rule in rules)
            {
                await _firewall.DeleteRuleAsync(rule.Name, ct).ConfigureAwait(false);
                deleted++;
            }
            await _audit.WriteAsync(SecurityEventType.FirewallRuleDeleted, EventSeverity.Info,
                $"Deleted all NetShield rules ({deleted})", null, ct).ConfigureAwait(false);
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return OperationResult.Success($"Removed {deleted} NetShield rule(s).");
        }
        catch (FirewallOperationException ex)
        {
            await SafeRefreshAsync(ct).ConfigureAwait(false);
            return await FailAsync("remove all rules", ex, ct).ConfigureAwait(false);
        }
    }

    private async Task<OperationResult> FailAsync(string action, FirewallOperationException ex, CancellationToken ct)
    {
        var type = ex.Failure == FirewallFailure.PermissionDenied ? SecurityEventType.PermissionError : SecurityEventType.ApplicationError;
        var severity = ex.Failure == FirewallFailure.InvalidRequest ? EventSeverity.Warning : EventSeverity.Error;
        _logger.LogWarning(ex, "Could not {Action}", action);
        await _audit.WriteAsync(type, severity, $"Could not {action}: {ex.Message}", ex.InnerException?.Message, ct).ConfigureAwait(false);
        return OperationResult.Failure(ex.Message);
    }

    private async Task SafeRefreshAsync(CancellationToken ct)
    {
        try { await _state.RefreshAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Refresh after rule change failed");
        }
    }

    private static SecurityEventType EventTypeFor(ManagedFirewallRule rule) => rule switch
    {
        { Action: RuleAction.Block, RemoteAddress: not null, Port: null, ApplicationPath: null } => SecurityEventType.IpBlocked,
        { Action: RuleAction.Block, Port: not null, RemoteAddress: null, ApplicationPath: null } => SecurityEventType.PortBlocked,
        _ => SecurityEventType.FirewallRuleCreated
    };

    private static string Describe(ManagedFirewallRule r)
    {
        var parts = new List<string> { r.Action.ToString().ToLowerInvariant(), r.Direction.ToString().ToLowerInvariant() };
        if (r.RemoteAddress is not null) parts.Add($"address {r.RemoteAddress}");
        if (r.Port is not null) parts.Add($"{r.ProtocolDisplay} port {r.Port}");
        if (r.ApplicationPath is not null) parts.Add(Path.GetFileName(r.ApplicationPath));
        return $"rule ({string.Join(", ", parts)})";
    }
}
