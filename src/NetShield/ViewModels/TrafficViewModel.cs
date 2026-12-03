using NetShield.Models;
using NetShield.Services;
using NetShield.Utilities;

namespace NetShield.ViewModels;

/// <summary>Shared live-traffic state used by both the Dashboard and the Live Traffic page.</summary>
public sealed class TrafficViewModel : ObservableObject
{
    private readonly INetworkMonitorService _monitor;
    private string _downloadSpeedText = "Waiting…";
    private string _uploadSpeedText = "Waiting…";
    private string _totalTrafficText = "Waiting…";
    private string _totalReceivedText = "—";
    private string _totalSentText = "—";
    private string _peakDownloadText = "—";
    private string _peakUploadText = "—";
    private IReadOnlyList<double> _downloadSeries = Array.Empty<double>();
    private IReadOnlyList<double> _uploadSeries = Array.Empty<double>();
    private IReadOnlyList<ProtocolShare> _protocolShares = Array.Empty<ProtocolShare>();
    private string _protocolNote = "Waiting for the first reading…";

    public TrafficViewModel(INetworkMonitorService monitor)
    {
        _monitor = monitor;
        _monitor.SampleCollected += (_, _) => Update();
        Update();
    }

    public string DownloadSpeedText { get => _downloadSpeedText; private set => SetProperty(ref _downloadSpeedText, value); }
    public string UploadSpeedText { get => _uploadSpeedText; private set => SetProperty(ref _uploadSpeedText, value); }
    public string TotalTrafficText { get => _totalTrafficText; private set => SetProperty(ref _totalTrafficText, value); }
    public string TotalReceivedText { get => _totalReceivedText; private set => SetProperty(ref _totalReceivedText, value); }
    public string TotalSentText { get => _totalSentText; private set => SetProperty(ref _totalSentText, value); }
    public string PeakDownloadText { get => _peakDownloadText; private set => SetProperty(ref _peakDownloadText, value); }
    public string PeakUploadText { get => _peakUploadText; private set => SetProperty(ref _peakUploadText, value); }
    public IReadOnlyList<double> DownloadSeries { get => _downloadSeries; private set => SetProperty(ref _downloadSeries, value); }
    public IReadOnlyList<double> UploadSeries { get => _uploadSeries; private set => SetProperty(ref _uploadSeries, value); }
    public IReadOnlyList<ProtocolShare> ProtocolShares { get => _protocolShares; private set => SetProperty(ref _protocolShares, value); }
    public string ProtocolNote { get => _protocolNote; private set => SetProperty(ref _protocolNote, value); }

    private void Update()
    {
        var history = _monitor.GetHistory();
        if (history.Count > 0)
        {
            var latest = history[^1];
            DownloadSpeedText = ByteFormatter.FormatRate(latest.DownloadBytesPerSecond);
            UploadSpeedText = ByteFormatter.FormatRate(latest.UploadBytesPerSecond);
            TotalReceivedText = ByteFormatter.FormatBytes(latest.TotalBytesReceived);
            TotalSentText = ByteFormatter.FormatBytes(latest.TotalBytesSent);
            TotalTrafficText = ByteFormatter.FormatBytes(latest.TotalBytesReceived + latest.TotalBytesSent);
            DownloadSeries = history.Select(s => s.DownloadBytesPerSecond).ToArray();
            UploadSeries = history.Select(s => s.UploadBytesPerSecond).ToArray();
            PeakDownloadText = ByteFormatter.FormatRate(history.Max(s => s.DownloadBytesPerSecond));
            PeakUploadText = ByteFormatter.FormatRate(history.Max(s => s.UploadBytesPerSecond));
        }

        var counts = _monitor.ProtocolCounts;
        if (counts is null || counts.Total == 0)
        {
            ProtocolShares = Array.Empty<ProtocolShare>();
            ProtocolNote = "Protocol counters are unavailable on this system.";
            return;
        }

        ProtocolShares = new[]
        {
            Share("TCP", counts.TcpSegments, counts.Total),
            Share("UDP", counts.UdpDatagrams, counts.Total),
            Share("ICMP", counts.IcmpMessages, counts.Total)
        };
        ProtocolNote = "Packets (TCP segments, UDP datagrams, ICMP messages) counted by Windows since boot. Not byte volumes.";
    }

    private static ProtocolShare Share(string name, long count, long total)
    {
        var percent = total == 0 ? 0 : count * 100.0 / total;
        return new ProtocolShare(name, count.ToString("N0"), percent, $"{percent:0.#}%");
    }
}
