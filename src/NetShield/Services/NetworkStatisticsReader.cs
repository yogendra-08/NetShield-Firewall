using System.Net.NetworkInformation;
using NetShield.Models;

namespace NetShield.Services;

internal static class NetworkStatisticsReader
{
    /// <summary>Cumulative bytes over all active, non-loopback, non-tunnel adapters.</summary>
    public static TrafficTotals ReadTotals()
    {
        long received = 0, sent = 0;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            var stats = nic.GetIPStatistics();
            received += stats.BytesReceived;
            sent += stats.BytesSent;
        }
        return new TrafficTotals(received, sent);
    }

    /// <summary>Packet counters from the Windows TCP/IP stack. Returns null when they cannot be read.</summary>
    public static ProtocolPacketCounts? ReadProtocolCounts()
    {
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            var tcp4 = props.GetTcpIPv4Statistics();
            var udp4 = props.GetUdpIPv4Statistics();
            var icmp4 = props.GetIcmpV4Statistics();

            long tcp = tcp4.SegmentsReceived + tcp4.SegmentsSent;
            long udp = udp4.DatagramsReceived + udp4.DatagramsSent;
            long icmp = icmp4.MessagesReceived + icmp4.MessagesSent;

            try
            {
                var tcp6 = props.GetTcpIPv6Statistics();
                var udp6 = props.GetUdpIPv6Statistics();
                var icmp6 = props.GetIcmpV6Statistics();
                tcp += tcp6.SegmentsReceived + tcp6.SegmentsSent;
                udp += udp6.DatagramsReceived + udp6.DatagramsSent;
                icmp += icmp6.MessagesReceived + icmp6.MessagesSent;
            }
            catch (NetworkInformationException) { /* IPv6 unavailable */ }

            return new ProtocolPacketCounts(tcp, udp, icmp);
        }
        catch (NetworkInformationException)
        {
            return null;
        }
    }
}
