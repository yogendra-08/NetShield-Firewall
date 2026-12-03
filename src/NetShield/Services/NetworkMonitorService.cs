using System.Diagnostics;
using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Utilities;

namespace NetShield.Services;

public sealed class NetworkMonitorService : INetworkMonitorService, IBackgroundMonitor
{
    public const int MaxHistory = 120;

    private readonly ILogger<NetworkMonitorService> _logger;
    private readonly TimeSpan _interval;
    private readonly Func<TrafficTotals> _readTotals;
    private readonly Func<ProtocolPacketCounts?> _readProtocols;
    private readonly SynchronizationContext? _context = SynchronizationContext.Current;
    private readonly object _gate = new();
    private readonly Queue<TrafficSample> _history = new();
    private ProtocolPacketCounts? _protocolCounts;

    public NetworkMonitorService(ILogger<NetworkMonitorService> logger)
        : this(logger, TimeSpan.FromSeconds(1), NetworkStatisticsReader.ReadTotals, NetworkStatisticsReader.ReadProtocolCounts) { }

    internal NetworkMonitorService(
        ILogger<NetworkMonitorService> logger,
        TimeSpan interval,
        Func<TrafficTotals> readTotals,
        Func<ProtocolPacketCounts?> readProtocols)
    {
        _logger = logger;
        _interval = interval;
        _readTotals = readTotals;
        _readProtocols = readProtocols;
    }

    public event EventHandler<TrafficSample>? SampleCollected;

    public ProtocolPacketCounts? ProtocolCounts
    {
        get { lock (_gate) return _protocolCounts; }
    }

    public IReadOnlyList<TrafficSample> GetHistory()
    {
        lock (_gate) return _history.ToArray();
    }

    public Task RunAsync(CancellationToken cancellationToken) =>
        Task.Run(() => LoopAsync(cancellationToken), CancellationToken.None);

    private async Task LoopAsync(CancellationToken ct)
    {
        _logger.LogInformation("Traffic monitoring started");
        using var timer = new PeriodicTimer(_interval);
        TrafficTotals? previous = null;
        long previousTimestamp = 0;

        try
        {
            do
            {
                try
                {
                    var totals = _readTotals();
                    var now = Stopwatch.GetTimestamp();
                    double down = 0, up = 0;

                    if (previous is not null)
                    {
                        var seconds = Stopwatch.GetElapsedTime(previousTimestamp, now).TotalSeconds;
                        down = TrafficCalculator.BytesPerSecond(previous.BytesReceived, totals.BytesReceived, seconds);
                        up = TrafficCalculator.BytesPerSecond(previous.BytesSent, totals.BytesSent, seconds);
                    }
                    previous = totals;
                    previousTimestamp = now;

                    var sample = new TrafficSample(DateTime.UtcNow, totals.BytesReceived, totals.BytesSent, down, up);
                    var protocols = _readProtocols();
                    lock (_gate)
                    {
                        _history.Enqueue(sample);
                        while (_history.Count > MaxHistory) _history.Dequeue();
                        _protocolCounts = protocols;
                    }
                    UiContext.Post(_context, () => SampleCollected?.Invoke(this, sample));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Could not read network statistics");
                }
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // normal shutdown
        }
        _logger.LogInformation("Traffic monitoring stopped");
    }
}
