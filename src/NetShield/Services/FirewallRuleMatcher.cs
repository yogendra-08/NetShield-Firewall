using System.Net;
using NetShield.Models;

namespace NetShield.Services;

/// <summary>
/// Answers "would a NetShield block rule cover this remote IP?". Only rules that block a whole
/// address (no port or application restriction, TCP or any protocol) are considered.
/// </summary>
public static class FirewallRuleMatcher
{
    public static bool IsBlockedByRule(IPAddress remote, IEnumerable<ManagedFirewallRule> rules)
    {
        foreach (var rule in rules)
        {
            if (!rule.IsEnabled || rule.Action != RuleAction.Block || rule.RemoteAddress is null) continue;
            if (rule.Port is not null || rule.ApplicationPath is not null) continue;
            if (rule.Protocol == RuleProtocol.Udp) continue;

            foreach (var entry in rule.RemoteAddress.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (Matches(remote, entry)) return true;
        }
        return false;
    }

    private static bool Matches(IPAddress ip, string entry)
    {
        var slash = entry.IndexOf('/');
        if (slash < 0)
            return IPAddress.TryParse(entry, out var single) && Canonical(single).Equals(Canonical(ip));

        if (!IPAddress.TryParse(entry[..slash], out var network) || !int.TryParse(entry[(slash + 1)..], out var prefix))
            return false;

        var a = Canonical(network).GetAddressBytes();
        var b = Canonical(ip).GetAddressBytes();
        if (a.Length != b.Length || prefix < 0 || prefix > a.Length * 8) return false;

        var fullBytes = prefix / 8;
        for (var i = 0; i < fullBytes; i++)
            if (a[i] != b[i]) return false;

        var remainder = prefix % 8;
        if (remainder == 0) return true;
        var mask = (byte)(0xFF << (8 - remainder));
        return (a[fullBytes] & mask) == (b[fullBytes] & mask);
    }

    private static IPAddress Canonical(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}
