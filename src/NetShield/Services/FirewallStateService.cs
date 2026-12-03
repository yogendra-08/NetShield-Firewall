using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Utilities;

namespace NetShield.Services;

/// <summary>Single source of truth for firewall status and NetShield rules. Refreshes periodically and on demand.</summary>
public sealed class FirewallStateService : IFirewallStateService, IBackgroundMonitor
{
    private readonly IFirewallService _firewall;
    private readonly ILoggingService _audit;
    private readonly ILogger<FirewallStateService> _logger;
    private readonly TimeSpan _interval;
    private readonly SynchronizationContext? _context = SynchronizationContext.Current;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private volatile FirewallStatus? _status;
    private volatile IReadOnlyList<ManagedFirewallRule> _rules = Array.Empty<ManagedFirewallRule>();

    public FirewallStateService(IFirewallService firewall, ILoggingService audit, ILogger<FirewallStateService> logger)
        : this(firewall, audit, logger, TimeSpan.FromSeconds(5)) { }

    internal FirewallStateService(IFirewallService firewall, ILoggingService audit, ILogger<FirewallStateService> logger, TimeSpan interval)
    {
        _firewall = firewall;
        _audit = audit;
        _logger = logger;
        _interval = interval;
    }

    public FirewallStatus? Status => _status;
    public IReadOnlyList<ManagedFirewallRule> Rules => _rules;
    public string? LastError { get; private set; }
    public event EventHandler? Changed;

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        await _refreshGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var previous = _status;
            var status = await _firewall.GetStatusAsync(ct).ConfigureAwait(false);
            var rules = _rules;
            string? error = status.IsAvailable ? null : status.Error;

            if (status.IsAvailable)
            {
                try { rules = await _firewall.GetManagedRulesAsync(ct).ConfigureAwait(false); }
                catch (FirewallOperationException ex) { error = ex.Message; }
            }

            _status = status;
            _rules = rules;
            LastError = error;

            if (previous is not null && previous.Summary != status.Summary)
            {
                await _audit.WriteAsync(SecurityEventType.FirewallStatusChanged, EventSeverity.Warning,
                    $"Windows Firewall status changed: {previous.Summary} → {status.Summary}", status.Details, ct).ConfigureAwait(false);
            }
            UiContext.Post(_context, () => Changed?.Invoke(this, EventArgs.Empty));
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public Task RunAsync(CancellationToken cancellationToken) => Task.Run(async () =>
    {
        _logger.LogInformation("Firewall state monitoring started");
        using var timer = new PeriodicTimer(_interval);
        try
        {
            do
            {
                try { await RefreshAsync(cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Firewall refresh failed");
                }
            }
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) { }
        _logger.LogInformation("Firewall state monitoring stopped");
    }, CancellationToken.None);
}
