using Microsoft.Extensions.Logging.Abstractions;
using NetShield.Models;
using NetShield.Repositories;
using NetShield.Services;
using Xunit;

namespace NetShield.Tests;

public sealed class EventLogRepositoryTests : IAsyncLifetime
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"netshield-test-{Guid.NewGuid():N}.db");
    private EventLogRepository _repo = null!;

    public async Task InitializeAsync()
    {
        var db = new DatabaseService(_path);
        await db.InitializeAsync();
        _repo = new EventLogRepository(db);
    }

    public Task DisposeAsync()
    {
        try { File.Delete(_path); } catch (IOException) { }
        return Task.CompletedTask;
    }

    private static LogEntry Entry(SecurityEventType type, string message, string? details = null) =>
        new(0, DateTime.UtcNow, type, EventSeverity.Info, message, details);

    [Fact]
    public async Task Add_and_query_round_trips()
    {
        await _repo.AddAsync(Entry(SecurityEventType.IpBlocked, "Blocked 203.0.113.5", "rule-1"));
        var all = await _repo.QueryAsync(new LogQuery(null, null));
        var item = Assert.Single(all);
        Assert.Equal(SecurityEventType.IpBlocked, item.Type);
        Assert.Equal("rule-1", item.Details);
        Assert.Equal(DateTimeKind.Utc, item.TimestampUtc.Kind);
    }

    [Fact]
    public async Task Filters_by_type_and_search_and_orders_newest_first()
    {
        await _repo.AddAsync(Entry(SecurityEventType.IpBlocked, "first"));
        await _repo.AddAsync(Entry(SecurityEventType.PortBlocked, "port 445 blocked"));
        await _repo.AddAsync(Entry(SecurityEventType.PortBlocked, "100% done_ok"));

        Assert.Equal(2, (await _repo.QueryAsync(new LogQuery(null, SecurityEventType.PortBlocked))).Count);
        Assert.Single(await _repo.QueryAsync(new LogQuery("445", null)));
        Assert.Single(await _repo.QueryAsync(new LogQuery("100%", null)));      // % is escaped, not a wildcard
        Assert.Empty(await _repo.QueryAsync(new LogQuery("x' OR '1'='1", null))); // parameterised, no injection
        Assert.Equal("100% done_ok", (await _repo.QueryAsync(new LogQuery(null, null)))[0].Message);
    }

    [Fact]
    public async Task Clear_removes_everything()
    {
        await _repo.AddAsync(Entry(SecurityEventType.ApplicationStarted, "a"));
        Assert.Equal(1, await _repo.ClearAsync());
        Assert.Empty(await _repo.QueryAsync(new LogQuery(null, null)));
    }
}

public class NetworkMonitorServiceTests
{
    [Fact]
    public async Task Produces_samples_and_stops_on_cancellation()
    {
        var calls = 0;
        var service = new NetworkMonitorService(
            NullLogger<NetworkMonitorService>.Instance,
            TimeSpan.FromMilliseconds(20),
            () => { calls++; return new TrafficTotals(calls * 1000, calls * 500); },
            () => new ProtocolPacketCounts(10, 5, 1));

        using var cts = new CancellationTokenSource();
        var run = service.RunAsync(cts.Token);
        await Task.Delay(300);
        cts.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));   // must finish promptly after cancel

        var history = service.GetHistory();
        Assert.True(history.Count >= 2);
        Assert.Equal(0, history[0].DownloadBytesPerSecond);   // first sample has no baseline
        Assert.True(history[^1].DownloadBytesPerSecond > 0);
        Assert.Equal(16, service.ProtocolCounts!.Total);
    }
}

public class FirewallRuleManagerTests
{
    private sealed class FakeFirewall : IFirewallService
    {
        public Exception? ToThrow { get; set; }
        public bool IsElevated => true;
        public Task<FirewallStatus> GetStatusAsync(CancellationToken ct = default) => Task.FromResult(new FirewallStatus(true, true, true, true, null));
        public Task<IReadOnlyList<ManagedFirewallRule>> GetManagedRulesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ManagedFirewallRule>>(Array.Empty<ManagedFirewallRule>());
        public Task<ManagedFirewallRule> CreateRuleAsync(FirewallRuleRequest r, CancellationToken ct = default)
        {
            if (ToThrow is not null) throw ToThrow;
            return Task.FromResult(new ManagedFirewallRule("NetShield_1", "", r.Direction, r.Action, r.Protocol, r.RemoteAddress, r.Port, r.ApplicationPath, true));
        }
        public Task<ManagedFirewallRule> UpdateRuleAsync(string n, FirewallRuleRequest r, CancellationToken ct = default) => CreateRuleAsync(r, ct);
        public Task SetRuleEnabledAsync(string n, bool e, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteRuleAsync(string n, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakeAudit : ILoggingService
    {
        public List<(SecurityEventType Type, EventSeverity Severity)> Written { get; } = new();
        public event EventHandler? EntryWritten { add { } remove { } }
        public Task WriteAsync(SecurityEventType t, EventSeverity s, string m, string? d = null, CancellationToken ct = default)
        { Written.Add((t, s)); return Task.CompletedTask; }
    }

    private sealed class FakeState : IFirewallStateService
    {
        public FirewallStatus? Status => null;
        public IReadOnlyList<ManagedFirewallRule> Rules => Array.Empty<ManagedFirewallRule>();
        public string? LastError => null;
        public int Refreshes { get; private set; }
        public event EventHandler? Changed { add { } remove { } }
        public Task RefreshAsync(CancellationToken ct = default) { Refreshes++; return Task.CompletedTask; }
    }

    [Fact]
    public async Task Successful_ip_block_is_logged_and_state_refreshed()
    {
        var audit = new FakeAudit(); var state = new FakeState();
        var manager = new FirewallRuleManager(new FakeFirewall(), state, audit, NullLogger<FirewallRuleManager>.Instance);

        var result = await manager.CreateAsync(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any, "203.0.113.5"));

        Assert.True(result.Succeeded);
        Assert.Contains((SecurityEventType.IpBlocked, EventSeverity.Info), audit.Written);
        Assert.Equal(1, state.Refreshes);
    }

    [Fact]
    public async Task Port_block_is_logged_as_port_blocked()
    {
        var audit = new FakeAudit();
        var manager = new FirewallRuleManager(new FakeFirewall(), new FakeState(), audit, NullLogger<FirewallRuleManager>.Instance);
        await manager.CreateAsync(new FirewallRuleRequest(RuleDirection.Inbound, RuleAction.Block, RuleProtocol.Tcp, null, "445"));
        Assert.Contains(audit.Written, w => w.Type == SecurityEventType.PortBlocked);
    }

    [Fact]
    public async Task Permission_failure_returns_failure_and_logs_permission_error()
    {
        var audit = new FakeAudit();
        var firewall = new FakeFirewall { ToThrow = new FirewallOperationException(FirewallFailure.PermissionDenied, "Administrator rights are required.") };
        var manager = new FirewallRuleManager(firewall, new FakeState(), audit, NullLogger<FirewallRuleManager>.Instance);

        var result = await manager.CreateAsync(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any, "203.0.113.5"));

        Assert.False(result.Succeeded);
        Assert.Contains("Administrator", result.Message);
        Assert.Contains((SecurityEventType.PermissionError, EventSeverity.Error), audit.Written);
    }
}
