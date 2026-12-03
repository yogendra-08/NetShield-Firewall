using System.IO;
using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;
using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Utilities;

namespace NetShield.Services;

/// <summary>
/// Talks to Windows Defender Firewall through the documented HNetCfg.FwPolicy2 / HNetCfg.FWRule COM objects.
/// COM is late-bound (dynamic) so no interop assembly is needed. Only rules that carry the NetShield
/// name prefix AND group are ever read for management, modified or removed.
/// </summary>
public sealed class FirewallService : IFirewallService
{
    private const int ProfileDomain = 1, ProfilePrivate = 2, ProfilePublic = 4;
    private const int AllProfiles = int.MaxValue;           // NET_FW_PROFILE2_ALL
    private const int DirectionIn = 1, DirectionOut = 2;    // NET_FW_RULE_DIRECTION
    private const int ActionBlock = 0, ActionAllow = 1;     // NET_FW_ACTION
    private const int ProtoTcp = 6, ProtoUdp = 17, ProtoAny = 256;

    private readonly ILogger<FirewallService> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public FirewallService(ILogger<FirewallService> logger) => _logger = logger;

    public bool IsElevated => ElevationHelper.IsElevated;

    public async Task<FirewallStatus> GetStatusAsync(CancellationToken ct = default)
    {
        try
        {
            return await RunAsync<FirewallStatus>("read firewall status", () =>
            {
                dynamic policy = NewPolicy();
                return new FirewallStatus(
                    true,
                    (bool)policy.FirewallEnabled(ProfileDomain),
                    (bool)policy.FirewallEnabled(ProfilePrivate),
                    (bool)policy.FirewallEnabled(ProfilePublic),
                    null);
            }, ct).ConfigureAwait(false);
        }
        catch (FirewallOperationException ex)
        {
            return FirewallStatus.Unavailable(ex.Message);
        }
    }

    public Task<IReadOnlyList<ManagedFirewallRule>> GetManagedRulesAsync(CancellationToken ct = default) =>
        RunAsync<IReadOnlyList<ManagedFirewallRule>>("list firewall rules", () =>
        {
            dynamic policy = NewPolicy();
            var result = new List<ManagedFirewallRule>();
            foreach (dynamic rule in policy.Rules)
            {
                string? name = rule.Name;
                string? grouping = rule.Grouping;
                if (FirewallNaming.IsManaged(name, grouping))
                    result.Add(ToModel(rule));
            }
            return result.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }, ct);

    public async Task<ManagedFirewallRule> CreateRuleAsync(FirewallRuleRequest request, CancellationToken ct = default)
    {
        var normalized = ValidateAndRequireElevation(request, "create firewall rules");
        var name = FirewallNaming.CreateName(normalized);
        var created = await RunAsync<ManagedFirewallRule>("create firewall rule", () =>
        {
            dynamic policy = NewPolicy();
            ManagedFirewallRule result = AddAndVerify(policy, normalized, name, enabled: true);
            return result;
        }, ct).ConfigureAwait(false);
        _logger.LogInformation("Created firewall rule {RuleName}", name);
        return created;
    }

    public async Task<ManagedFirewallRule> UpdateRuleAsync(string ruleName, FirewallRuleRequest request, CancellationToken ct = default)
    {
        var normalized = ValidateAndRequireElevation(request, "edit firewall rules");
        // Safe edit: add and verify the replacement first, remove the original only afterwards.
        // If anything fails, the original rule is left exactly as it was. The rule gets a new name.
        var updated = await RunAsync<ManagedFirewallRule>("update firewall rule", () =>
        {
            dynamic policy = NewPolicy();
            dynamic liveRule = FindManagedRule(policy, ruleName);
            ManagedFirewallRule existing = ToModel(liveRule);
            ManagedFirewallRule replacement = AddAndVerify(policy, normalized, FirewallNaming.CreateName(normalized), existing.IsEnabled);
            policy.Rules.Remove(ruleName);
            return replacement;
        }, ct).ConfigureAwait(false);
        _logger.LogInformation("Updated firewall rule {Old} -> {New}", ruleName, updated.Name);
        return updated;
    }

    public async Task SetRuleEnabledAsync(string ruleName, bool enabled, CancellationToken ct = default)
    {
        RequireElevation("change firewall rules");
        await RunAsync<bool>("change firewall rule state", () =>
        {
            dynamic policy = NewPolicy();
            dynamic rule = FindManagedRule(policy, ruleName);
            rule.Enabled = enabled;
            dynamic verify = FindManagedRule(policy, ruleName);
            ManagedFirewallRule after = ToModel(verify);
            if (after.IsEnabled != enabled)
                throw new FirewallOperationException(FirewallFailure.VerificationFailed,
                    "Windows did not apply the change to the rule.");
            return true;
        }, ct).ConfigureAwait(false);
    }

    public async Task DeleteRuleAsync(string ruleName, CancellationToken ct = default)
    {
        RequireElevation("delete firewall rules");
        await RunAsync<bool>("delete firewall rule", () =>
        {
            dynamic policy = NewPolicy();
            FindManagedRule(policy, ruleName);   // throws unless the rule exists and is owned by NetShield
            policy.Rules.Remove(ruleName);
            return true;
        }, ct).ConfigureAwait(false);
        _logger.LogInformation("Deleted firewall rule {RuleName}", ruleName);
    }

    // ---- helpers -------------------------------------------------------------------------

    private FirewallRuleRequest ValidateAndRequireElevation(FirewallRuleRequest request, string action)
    {
        var validation = FirewallRuleRequestValidator.Validate(request);
        if (!validation.IsValid)
            throw new FirewallOperationException(FirewallFailure.InvalidRequest, string.Join(" ", validation.Errors));
        RequireElevation(action);
        return validation.Request!;
    }

    private void RequireElevation(string action)
    {
        if (!IsElevated)
            throw new FirewallOperationException(FirewallFailure.PermissionDenied,
                $"Administrator rights are required to {action}. Use Settings > Restart as administrator.");
    }

    private async Task<T> RunAsync<T>(string operation, Func<T> work, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() =>
            {
                ct.ThrowIfCancellationRequested();
                return work();
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var translated = Translate(ex, operation);
            _logger.LogWarning(ex, "Firewall operation failed: {Operation}", operation);
            throw translated;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static FirewallOperationException Translate(Exception ex, string operation) => ex switch
    {
        FirewallOperationException f => f,
        UnauthorizedAccessException => new(FirewallFailure.PermissionDenied,
            $"Windows denied permission to {operation}. Run NetShield as administrator.", ex),
        COMException { HResult: unchecked((int)0x80070005) } => new(FirewallFailure.PermissionDenied,
            $"Windows denied permission to {operation}. Run NetShield as administrator.", ex),
        FileNotFoundException => new(FirewallFailure.NotFound, "The rule no longer exists in Windows Firewall.", ex),
        COMException c => new(FirewallFailure.Unavailable,
            $"Windows Firewall reported an error (0x{c.HResult:X8}) while trying to {operation}.", ex),
        RuntimeBinderException => new(FirewallFailure.Unavailable,
            $"Windows Firewall returned unexpected data while trying to {operation}.", ex),
        _ => new(FirewallFailure.Unavailable, $"Could not {operation}: {ex.Message}", ex)
    };

    private static dynamic NewPolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new FirewallOperationException(FirewallFailure.Unavailable,
                "The Windows Defender Firewall COM interface is not available on this system.");
        return Activator.CreateInstance(type)!;
    }

    private static dynamic FindManagedRule(dynamic policy, string ruleName)
    {
        dynamic rule = policy.Rules.Item(ruleName);   // FileNotFoundException when missing
        string? name = rule.Name;
        string? grouping = rule.Grouping;
        if (!FirewallNaming.IsManaged(name, grouping))
            throw new FirewallOperationException(FirewallFailure.NotManagedByNetShield,
                "That rule is not managed by NetShield and will not be modified.");
        return rule;
    }

    private static ManagedFirewallRule AddAndVerify(dynamic policy, FirewallRuleRequest request, string name, bool enabled)
    {
        dynamic rule = BuildRule(request, name, enabled);
        policy.Rules.Add(rule);

        try
        {
            dynamic live = policy.Rules.Item(name);
            ManagedFirewallRule stored = ToModel(live);
            if (!Matches(stored, request, enabled))
                throw new FirewallOperationException(FirewallFailure.VerificationFailed,
                    "Windows stored the rule differently than requested, so it was removed again.");
            return stored;
        }
        catch
        {
            try { policy.Rules.Remove(name); } catch { /* best-effort rollback */ }
            throw;
        }
    }

    private static dynamic BuildRule(FirewallRuleRequest r, string name, bool enabled)
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new FirewallOperationException(FirewallFailure.Unavailable,
                "The Windows Defender Firewall COM interface is not available on this system.");
        dynamic rule = Activator.CreateInstance(type)!;

        rule.Name = name;
        rule.Description = $"Created by NetShield on {DateTime.UtcNow:u}. Managed from within NetShield.";
        rule.Grouping = FirewallNaming.Group;
        rule.Direction = r.Direction == RuleDirection.Inbound ? DirectionIn : DirectionOut;
        rule.Action = r.Action == RuleAction.Block ? ActionBlock : ActionAllow;
        rule.Profiles = AllProfiles;
        rule.Protocol = r.Protocol switch { RuleProtocol.Tcp => ProtoTcp, RuleProtocol.Udp => ProtoUdp, _ => ProtoAny };

        // Protocol must be set before ports. Inbound: the port is on this machine. Outbound: on the remote side.
        if (r.Port is not null)
        {
            if (r.Direction == RuleDirection.Inbound) rule.LocalPorts = r.Port;
            else rule.RemotePorts = r.Port;
        }
        if (r.RemoteAddress is not null) rule.RemoteAddresses = r.RemoteAddress;
        if (r.ApplicationPath is not null) rule.ApplicationName = r.ApplicationPath;

        rule.Enabled = enabled;
        return rule;
    }

    private static ManagedFirewallRule ToModel(dynamic rule)
    {
        int direction = rule.Direction;
        int action = rule.Action;
        int protocol = rule.Protocol;
        var inbound = direction == DirectionIn;

        string? ports = null;
        try { ports = inbound ? (string?)rule.LocalPorts : (string?)rule.RemotePorts; } catch { /* not applicable */ }

        string? addresses = null;
        try { addresses = (string?)rule.RemoteAddresses; } catch { /* not applicable */ }

        string? app = null;
        try { app = (string?)rule.ApplicationName; } catch { /* not applicable */ }

        return new ManagedFirewallRule(
            (string)rule.Name,
            (string?)rule.Description ?? string.Empty,
            inbound ? RuleDirection.Inbound : RuleDirection.Outbound,
            action == ActionBlock ? RuleAction.Block : RuleAction.Allow,
            protocol switch { ProtoTcp => RuleProtocol.Tcp, ProtoUdp => RuleProtocol.Udp, _ => RuleProtocol.Any },
            AddressNormalizer.FromWindows(addresses),
            string.IsNullOrWhiteSpace(ports) || ports == "*" ? null : ports,
            string.IsNullOrWhiteSpace(app) || app == "*" ? null : app,
            (bool)rule.Enabled);
    }

    private static bool Matches(ManagedFirewallRule stored, FirewallRuleRequest r, bool enabled) =>
        stored.IsEnabled == enabled &&
        stored.Direction == r.Direction &&
        stored.Action == r.Action &&
        stored.Protocol == r.Protocol &&
        stored.Port == r.Port &&
        stored.RemoteAddress == AddressNormalizer.FromWindows(r.RemoteAddress) &&
        string.Equals(stored.ApplicationPath, r.ApplicationPath, StringComparison.OrdinalIgnoreCase);
}
