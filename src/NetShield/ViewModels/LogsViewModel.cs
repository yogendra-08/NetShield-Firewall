using Microsoft.Extensions.Logging;
using NetShield.Commands;
using NetShield.Models;
using NetShield.Repositories;
using NetShield.Services;

namespace NetShield.ViewModels;

public sealed class LogsViewModel : ObservableObject
{
    private readonly IEventLogRepository _repository;
    private readonly ILoggingService _audit;
    private readonly IDialogService _dialogs;
    private readonly ILogger<LogsViewModel> _logger;
    private int _version;
    private string _searchText = string.Empty;
    private EventFilterOption _selectedFilter;
    private IReadOnlyList<LogEntry> _entries = Array.Empty<LogEntry>();
    private LogEntry? _selectedEntry;
    private string _countText = string.Empty;
    private string? _error;

    public LogsViewModel(IEventLogRepository repository, ILoggingService audit, IDialogService dialogs, ILogger<LogsViewModel> logger)
    {
        _repository = repository;
        _audit = audit;
        _dialogs = dialogs;
        _logger = logger;

        Filters = new[] { new EventFilterOption("All events", null) }
            .Concat(Enum.GetValues<SecurityEventType>().Select(t => new EventFilterOption(t.ToString(), t)))
            .ToList();
        _selectedFilter = Filters[0];

        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        ClearCommand = new AsyncRelayCommand(ClearAsync);
        _audit.EntryWritten += (_, _) => _ = RefreshAsync();
        _ = RefreshAsync();
    }

    public IReadOnlyList<EventFilterOption> Filters { get; }
    public string SearchText { get => _searchText; set { if (SetProperty(ref _searchText, value)) _ = RefreshAsync(); } }
    public EventFilterOption SelectedFilter { get => _selectedFilter; set { if (SetProperty(ref _selectedFilter, value)) _ = RefreshAsync(); } }
    public IReadOnlyList<LogEntry> Entries { get => _entries; private set => SetProperty(ref _entries, value); }
    public LogEntry? SelectedEntry { get => _selectedEntry; set => SetProperty(ref _selectedEntry, value); }
    public string CountText { get => _countText; private set => SetProperty(ref _countText, value); }
    public string? Error { get => _error; private set => SetProperty(ref _error, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand ClearCommand { get; }

    public async Task RefreshAsync()
    {
        var version = Interlocked.Increment(ref _version);
        try
        {
            var search = string.IsNullOrWhiteSpace(SearchText) ? null : SearchText.Trim();
            var items = await _repository.QueryAsync(new LogQuery(search, SelectedFilter.Type));
            if (version != _version) return;   // a newer query was started; drop this result

            Entries = items;
            CountText = $"{items.Count} event(s)";
            Error = null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Reading the event log failed");
            Error = $"Could not read the event log: {ex.Message}";
        }
    }

    private async Task ClearAsync()
    {
        if (!_dialogs.Confirm("Clear logs", "Permanently delete all recorded events? This cannot be undone.")) return;
        var removed = await _repository.ClearAsync();
        await _audit.WriteAsync(SecurityEventType.LogsCleared, EventSeverity.Info, $"Event log cleared ({removed} entries removed)");
    }
}
