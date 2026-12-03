using System.IO;
using System.Text;
using NetShield.Models;

namespace NetShield.Services;

/// <summary>
/// Ownership convention: a rule belongs to NetShield only if its name starts with "NetShield_"
/// AND its group is "NetShield". Everything else in Windows Firewall is never touched.
/// </summary>
public static class FirewallNaming
{
    public const string Prefix = "NetShield_";
    public const string Group = "NetShield";

    public static string CreateName(FirewallRuleRequest request, Guid? id = null)
    {
        var token = (id ?? Guid.NewGuid()).ToString("N")[..8];
        var target = request.RemoteAddress
            ?? (request.Port is not null ? $"{request.Protocol}-{request.Port}" : null)
            ?? Path.GetFileNameWithoutExtension(request.ApplicationPath)
            ?? "rule";
        return Sanitize($"{Prefix}{token}_{request.Action}_{request.Direction}_{target}");
    }

    public static bool IsManaged(string? name, string? grouping) =>
        string.Equals(grouping, Group, StringComparison.Ordinal) &&
        name?.StartsWith(Prefix, StringComparison.Ordinal) == true;

    private static string Sanitize(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
            sb.Append(char.IsLetterOrDigit(ch) || ch is '_' or '-' or '.' ? ch : '-');
        return sb.Length > 100 ? sb.ToString(0, 100) : sb.ToString();
    }
}
