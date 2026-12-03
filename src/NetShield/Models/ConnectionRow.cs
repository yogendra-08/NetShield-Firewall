using System.Net;
using System.Net.Sockets;
using NetShield.Services;

namespace NetShield.Models;

/// <summary>Display-ready view of one TCP connection.</summary>
public sealed record ConnectionRow(
    string ProcessName,
    int ProcessId,
    string Protocol,
    string LocalAddress,
    string LocalPort,
    string RemoteAddress,
    string RemotePort,
    string State,
    string FirewallStatus,
    string? BlockableRemoteIp)
{
    public string PortsDisplay => $"{LocalPort} → {RemotePort}";

    public static ConnectionRow From(ConnectionInfo c, IReadOnlyList<ManagedFirewallRule> rules)
    {
        var hasRemote = c.State != TcpConnectionState.Listen && !IsUnspecified(c.RemoteAddress);
        var firewall = !hasRemote
            ? "Not applicable"
            : FirewallRuleMatcher.IsBlockedByRule(c.RemoteAddress, rules)
                ? "Blocked by NetShield rule"
                : "No NetShield rule";

        return new ConnectionRow(
            c.ProcessName,
            c.ProcessId,
            "TCP",
            c.LocalAddress.ToString(),
            c.LocalPort.ToString(),
            hasRemote ? c.RemoteAddress.ToString() : "—",
            hasRemote ? c.RemotePort.ToString() : "—",
            c.State.ToString(),
            firewall,
            hasRemote ? c.RemoteAddress.ToString() : null);
    }

    private static bool IsUnspecified(IPAddress address) =>
        address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
        (address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes().All(b => b == 0));
}
