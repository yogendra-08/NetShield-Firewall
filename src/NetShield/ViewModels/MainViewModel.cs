using System.Windows;
using NetShield.Commands;
using NetShield.Services;
using NetShield.Utilities;

namespace NetShield.ViewModels;

public sealed record NavigationItem(string Title, string Glyph, Type ViewModelType);

public sealed class MainViewModel : ObservableObject
{
    private readonly INavigationService _navigation;
    private NavigationItem? _selected;

    public MainViewModel(INavigationService navigation)
    {
        _navigation = navigation;
        Items = new[]
        {
            new NavigationItem("Dashboard", "\uE80F", typeof(DashboardViewModel)),
            new NavigationItem("Live Traffic", "\uE895", typeof(LiveTrafficViewModel)),
            new NavigationItem("Connections", "\uE774", typeof(ConnectionsViewModel)),
            new NavigationItem("Firewall Rules", "\uE72E", typeof(FirewallRulesViewModel)),
            new NavigationItem("Blocked List", "\uE711", typeof(BlockedListViewModel)),
            new NavigationItem("Logs", "\uE8A5", typeof(LogsViewModel)),
            new NavigationItem("Settings", "\uE713", typeof(SettingsViewModel))
        };

        _navigation.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(INavigationService.CurrentViewModel)) SyncSelection();
        };
        RestartAsAdminCommand = new RelayCommand(() =>
        {
            if (ElevationHelper.TryRestartElevated()) Application.Current.Shutdown();
        });

        SelectedItem = Items[0];
    }

    public INavigationService Navigation => _navigation;
    public IReadOnlyList<NavigationItem> Items { get; }
    public bool ShowElevationBanner => !ElevationHelper.IsElevated;
    public RelayCommand RestartAsAdminCommand { get; }

    public NavigationItem? SelectedItem
    {
        get => _selected;
        set
        {
            if (SetProperty(ref _selected, value) && value is not null)
                _navigation.NavigateTo(value.ViewModelType);
        }
    }

    private void SyncSelection()
    {
        var type = _navigation.CurrentViewModel?.GetType();
        var match = Items.FirstOrDefault(i => i.ViewModelType == type);
        if (match is not null && match != _selected)
        {
            _selected = match;
            OnPropertyChanged(nameof(SelectedItem));
        }
    }
}
