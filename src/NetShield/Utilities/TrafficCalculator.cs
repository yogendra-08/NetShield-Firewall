namespace NetShield.Utilities;

public static class TrafficCalculator
{
    /// <summary>
    /// Bytes per second between two cumulative counters. Counters can go backwards when an adapter
    /// disappears, so negative deltas are treated as zero instead of producing negative speeds.
    /// </summary>
    public static double BytesPerSecond(long previous, long current, double elapsedSeconds)
    {
        if (elapsedSeconds <= 0) return 0;
        var delta = current - previous;
        return delta <= 0 ? 0 : delta / elapsedSeconds;
    }
}
