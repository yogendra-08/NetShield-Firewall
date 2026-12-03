using System.Windows;
using System.Windows.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Repositories;
using NetShield.Services;
using NetShield.Utilities;
using NetShield.ViewModels;

namespace NetShield;

public partial class App : Application
{
    private readonly CancellationTokenSource _shutdown = new();
    private readonly List<Task> _monitors = new();
    private ServiceProvider? _services;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        _services = ConfigureServices();

        try
        {
            await _services.GetRequiredService<IDatabaseService>().InitializeAsync();
        }
        catch (Exception ex)
        {
            _services.GetRequiredService<ILogger<App>>().LogError(ex, "Database initialisation failed");
            MessageBox.Show($"The event log database could not be opened:\n{ex.Message}\n\nNetShield will continue without persistent logs.",
                "NetShield", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        var window = new MainWindow { DataContext = _services.GetRequiredService<MainViewModel>() };
        MainWindow = window;
        window.Show();

        var audit = _services.GetRequiredService<ILoggingService>();
        await audit.WriteAsync(SecurityEventType.ApplicationStarted, EventSeverity.Info,
            "NetShield started", ElevationHelper.IsElevated ? "Running as administrator" : "Running without administrator rights");

        foreach (var monitor in _services.GetServices<IBackgroundMonitor>())
            _monitors.Add(monitor.RunAsync(_shutdown.Token));

        await audit.WriteAsync(SecurityEventType.MonitoringStarted, EventSeverity.Info,
            "Traffic, connection and firewall monitoring started");
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _shutdown.Cancel();
        try { Task.WaitAll(_monitors.ToArray(), TimeSpan.FromSeconds(2)); }
        catch (AggregateException) { /* monitors swallow their own errors; nothing useful to do on exit */ }
        _services?.Dispose();
        _shutdown.Dispose();
        base.OnExit(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _services?.GetService<ILogger<App>>()?.LogError(e.Exception, "Unhandled UI exception");
        _ = _services?.GetService<ILoggingService>()?.WriteAsync(
            SecurityEventType.ApplicationError, EventSeverity.Error, "Unexpected application error", e.Exception.ToString());
        MessageBox.Show($"An unexpected error occurred:\n{e.Exception.Message}", "NetShield", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    private static ServiceProvider ConfigureServices()
    {
        var services = new ServiceCollection();

        services.AddLogging(b => b.AddDebug().SetMinimumLevel(LogLevel.Information));

        services.AddSingleton<IDatabaseService>(_ => new DatabaseService(AppPaths.DatabasePath));
        services.AddSingleton<IEventLogRepository, EventLogRepository>();
        services.AddSingleton<ILoggingService, LoggingService>();
        services.AddSingleton<IFirewallService, FirewallService>();

        services.AddSingleton<FirewallStateService>();
        services.AddSingleton<IFirewallStateService>(sp => sp.GetRequiredService<FirewallStateService>());
        services.AddSingleton<IBackgroundMonitor>(sp => sp.GetRequiredService<FirewallStateService>());

        services.AddSingleton<NetworkMonitorService>();
        services.AddSingleton<INetworkMonitorService>(sp => sp.GetRequiredService<NetworkMonitorService>());
        services.AddSingleton<IBackgroundMonitor>(sp => sp.GetRequiredService<NetworkMonitorService>());

        services.AddSingleton<ConnectionService>();
        services.AddSingleton<IConnectionService>(sp => sp.GetRequiredService<ConnectionService>());
        services.AddSingleton<IBackgroundMonitor>(sp => sp.GetRequiredService<ConnectionService>());

        services.AddSingleton<IFirewallRuleManager, FirewallRuleManager>();
        services.AddSingleton<INavigationService, NavigationService>();
        services.AddSingleton<IDialogService, DialogService>();

        services.AddSingleton<TrafficViewModel>();
        services.AddSingleton<MainViewModel>();
        services.AddSingleton<DashboardViewModel>();
        services.AddSingleton<LiveTrafficViewModel>();
        services.AddSingleton<ConnectionsViewModel>();
        services.AddSingleton<FirewallRulesViewModel>();
        services.AddSingleton<BlockedListViewModel>();
        services.AddSingleton<LogsViewModel>();
        services.AddSingleton<SettingsViewModel>();

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
    }
}
