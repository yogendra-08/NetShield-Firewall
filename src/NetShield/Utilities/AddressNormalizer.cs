using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace NetShield.Utilities;

/// <summary>
/// Windows returns single addresses as "1.2.3.4/255.255.255.255" and subnets with dotted masks.
/// This converts them back to the compact form the user typed so rules compare and display cleanly.
/// </summary>
public static class AddressNormalizer
{
    public static string? FromWindows(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Trim() == "*")
            return null;

        var entries = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(NormalizeEntry);
        return string.Join(", ", entries);
    }

    private static string NormalizeEntry(string entry)
    {
        var slash = entry.IndexOf('/');
        if (slash < 0) return entry;

        if (!IPAddress.TryParse(entry[..slash], out var ip)) return entry;

        var suffix = entry[(slash + 1)..];
        int prefix;
        if (int.TryParse(suffix, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
            prefix = parsed;
        else if (IPAddress.TryParse(suffix, out var mask) && mask.AddressFamily == AddressFamily.InterNetwork)
            prefix = mask.GetAddressBytes().Sum(b => BitOperations.PopCount(b));
        else
            return entry;

        var fullLength = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        return prefix == fullLength ? ip.ToString() : $"{ip}/{prefix}";
    }
}
