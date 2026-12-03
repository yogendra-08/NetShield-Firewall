using System.IO;

namespace NetShield.Utilities;

public static class AppPaths
{
    public static string DataDirectory { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetShield");

    public static string DatabasePath { get; } = Path.Combine(DataDirectory, "netshield.db");
}
