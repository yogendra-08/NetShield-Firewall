using System.IO;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetShield.Utilities;

/// <summary>Pure validation helpers. Everything the user types passes through here before it reaches Windows.</summary>
public static class InputValidator
{
    /// <summary>Accepts a single IPv4/IPv6 address or CIDR range and returns a canonical form.</summary>
    public static bool TryNormalizeAddress(string? input, out string normalized, out string error)
    {
        normalized = string.Empty;
        error = string.Empty;

        var text = input?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            error = "Enter an IP address.";
            return false;
        }

        var addressPart = text;
        int? prefix = null;
        var slash = text.IndexOf('/');
        if (slash >= 0)
        {
            addressPart = text[..slash];
            if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPrefix))
            {
                error = "The prefix length after '/' must be a whole number.";
                return false;
            }
            prefix = parsedPrefix;
        }

        if (!IPAddress.TryParse(addressPart, out var ip))
        {
            error = $"'{addressPart}' is not a valid IP address.";
            return false;
        }

        var isV4 = ip.AddressFamily == AddressFamily.InterNetwork;
        var isV6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
        if (!isV4 && !isV6)
        {
            error = "Only IPv4 and IPv6 addresses are supported.";
            return false;
        }

        // IPAddress.TryParse("1") succeeds (0.0.0.1). Require the full dotted form.
        if (isV4 && addressPart.Count(c => c == '.') != 3)
        {
            error = "IPv4 addresses need four parts, for example 203.0.113.5.";
            return false;
        }

        if (isV6 && (ip.ScopeId != 0 || addressPart.Contains('%')))
        {
            error = "IPv6 addresses with a zone identifier (%) are not supported.";
            return false;
        }

        if (isV6 && ip.IsIPv4MappedToIPv6)
        {
            error = "Use the plain IPv4 form instead of an IPv4-mapped IPv6 address.";
            return false;
        }

        if (IPAddress.IsLoopback(ip))
        {
            error = "Loopback addresses cannot be blocked: this would break local applications.";
            return false;
        }

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            error = "The unspecified address (0.0.0.0 or ::) is not a valid target.";
            return false;
        }

        if (prefix is int p)
        {
            var max = isV4 ? 32 : 128;
            if (p < 1 || p > max)
            {
                error = $"The prefix length must be between 1 and {max}.";
                return false;
            }
        }

        normalized = prefix is null ? ip.ToString() : $"{ip}/{prefix}";
        return true;
    }

    /// <summary>Accepts a single port (1-65535) or a range such as 8000-8100.</summary>
    public static bool TryNormalizePort(string? input, out string normalized, out string error)
    {
        normalized = string.Empty;
        error = string.Empty;

        var text = input?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            error = "Enter a port number.";
            return false;
        }

        var dash = text.IndexOf('-');
        if (dash < 0)
        {
            if (!TryParsePort(text, out var single))
            {
                error = "A port must be a whole number from 1 to 65535.";
                return false;
            }
            normalized = single.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        if (!TryParsePort(text[..dash].Trim(), out var start) || !TryParsePort(text[(dash + 1)..].Trim(), out var end))
        {
            error = "Both ends of a port range must be whole numbers from 1 to 65535.";
            return false;
        }

        if (start >= end)
        {
            error = "In a port range the first port must be lower than the second.";
            return false;
        }

        normalized = $"{start}-{end}";
        return true;
    }

    public static bool TryValidateApplicationPath(string? input, out string normalized, out string error)
    {
        normalized = string.Empty;
        error = string.Empty;

        var text = input?.Trim().Trim('"');
        if (string.IsNullOrEmpty(text))
        {
            error = "Enter the path to an application.";
            return false;
        }

        if (text.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || !Path.IsPathFullyQualified(text))
        {
            error = "Use a full path such as C:\\Program Files\\App\\app.exe.";
            return false;
        }

        if (!string.Equals(Path.GetExtension(text), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            error = "Only .exe files can be used for application rules.";
            return false;
        }

        if (!File.Exists(text))
        {
            error = "That file does not exist.";
            return false;
        }

        normalized = text;
        return true;
    }

    private static bool TryParsePort(string text, out int port) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is >= 1 and <= 65535;
}
