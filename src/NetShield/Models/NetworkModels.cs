using System.Net;

namespace NetShield.Models;

public sealed record TrafficTotals(long BytesReceived, long BytesSent);

/// <summary>
/// Packet-level counters maintained by the Windows TCP/IP stack since boot.
/// These count TCP segments, UDP datagrams and ICMP messages (sent + received); they are not byte counts.
/// </summary>
public sealed record ProtocolPacketCounts(long TcpSegments, long UdpDatagrams, long IcmpMessages)
{
    public long Total => TcpSegments + UdpDatagrams + IcmpMessages;
}

public sealed record TrafficSample(
    DateTime TimestampUtc,
    long TotalBytesReceived,
    long TotalBytesSent,
    double DownloadBytesPerSecond,
    double UploadBytesPerSecond);

public sealed record ConnectionInfo(
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort,
    TcpConnectionState State,
    int ProcessId,
    string ProcessName = "Unavailable");

public sealed record ProtocolShare(string Name, string CountText, double Percent, string PercentText);

public sealed record LogEntry(
    long Id,
    DateTime TimestampUtc,
    SecurityEventType Type,
    EventSeverity Severity,
    string Message,
    string? Details)
{
    public string LocalTime => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
}

public sealed record LogQuery(string? SearchText, SecurityEventType? Type, int Limit = 500);

public sealed record EventFilterOption(string Label, SecurityEventType? Type);
