using System.Diagnostics;
using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Utilities;

namespace NetShield.Services;

public sealed class ConnectionService : IConnectionService, IBackgroundMonitor
{
    private readonly ILogger<ConnectionService> _logger;
    private readonly TimeSpan _interval;
    private readonly Func<IReadOnlyList<ConnectionInfo>> _reader;
    private readonly SynchronizationContext? _context = SynchronizationContext.Current;
    private volatile IReadOnlyList<ConnectionInfo> _snapshot = Array.Empty<ConnectionInfo>();

    public ConnectionService(ILogger<ConnectionService> logger)
        : this(logger, TimeSpan.FromSeconds(3), TcpTableReader.ReadAll) { }

    internal ConnectionService(ILogger<ConnectionService> logger, TimeSpan interval, Func<IReadOnlyList<ConnectionInfo>> reader)
    {
        _logger = logger;
        _interval = interval;
        _reader = reader;
    }

    public IReadOnlyList<ConnectionInfo> Snapshot => _snapshot;
    public string? LastError { get; private set; }
    public event EventHandler? Updated;

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        try
        {
            var snapshot = await Task.Run(() =>
            {
                var cache = new Dictionary<int, string>();
                return (IReadOnlyList<ConnectionInfo>)_reader()
                    .Select(c => c with { ProcessName = ResolveProcessName(c.ProcessId, cache) })
                    .ToList();
            }, ct).ConfigureAwait(false);

            _snapshot = snapshot;
            LastError = null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LastError = $"Could not read the connection table: {ex.Message}";
            _logger.LogWarning(ex, "Connection table read failed");
        }
        UiContext.Post(_context, () => Updated?.Invoke(this, EventArgs.Empty));
    }

    public Task RunAsync(CancellationToken cancellationToken) => Task.Run(async () =>
    {
        _logger.LogInformation("Connection monitoring started");
        using var timer = new PeriodicTimer(_interval);
        try
        {
            do { await RefreshAsync(cancellationToken).ConfigureAwait(false); }
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) { }
        _logger.LogInformation("Connection monitoring stopped");
    }, CancellationToken.None);

    private static string ResolveProcessName(int pid, Dictionary<int, string> cache)
    {
        if (cache.TryGetValue(pid, out var cached)) return cached;

        string name;
        if (pid == 0) name = "System Idle";
        else if (pid == 4) name = "System";
        else
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                name = process.ProcessName;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                name = "Unavailable";   // process exited or is not visible to this user
            }
        }
        cache[pid] = name;
        return name;
    }
}
