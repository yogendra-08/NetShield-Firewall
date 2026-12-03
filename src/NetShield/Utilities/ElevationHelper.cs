using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;

namespace NetShield.Utilities;

public static class ElevationHelper
{
    public static bool IsElevated { get; } = ReadElevation();

    private static bool ReadElevation()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Relaunches this executable through the UAC prompt. Returns false if the user declines.</summary>
    public static bool TryRestartElevated()
    {
        var path = Environment.ProcessPath;
        if (string.IsNullOrEmpty(path)) return false;

        try
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Win32Exception)
        {
            return false; // UAC prompt was cancelled
        }
    }
}
