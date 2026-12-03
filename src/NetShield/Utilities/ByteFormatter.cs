using System.Globalization;

namespace NetShield.Utilities;

public static class ByteFormatter
{
    private static readonly string[] Units = { "B", "KB", "MB", "GB", "TB" };

    public static string FormatBytes(double bytes)
    {
        if (bytes < 0) bytes = 0;
        var unit = 0;
        while (bytes >= 1024 && unit < Units.Length - 1)
        {
            bytes /= 1024;
            unit++;
        }
        var format = unit == 0 ? "0" : "0.##";
        return $"{bytes.ToString(format, CultureInfo.CurrentCulture)} {Units[unit]}";
    }

    public static string FormatRate(double bytesPerSecond) => $"{FormatBytes(bytesPerSecond)}/s";
}
