namespace NetShield.Utilities;

public static class UiContext
{
    /// <summary>
    /// Raises work on the captured UI context so background loops can publish events safely.
    /// With no context (unit tests) the action simply runs inline.
    /// </summary>
    public static void Post(SynchronizationContext? context, Action action)
    {
        if (context is null) action();
        else context.Post(static state => ((Action)state!)(), action);
    }
}
