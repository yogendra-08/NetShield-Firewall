namespace NetShield.ViewModels;

public sealed class LiveTrafficViewModel : ObservableObject
{
    public LiveTrafficViewModel(TrafficViewModel traffic) => Traffic = traffic;

    public TrafficViewModel Traffic { get; }
}
