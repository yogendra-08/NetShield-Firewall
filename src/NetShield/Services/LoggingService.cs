using Microsoft.Extensions.Logging;
using NetShield.Models;
using NetShield.Repositories;
using NetShield.Utilities;

namespace NetShield.Services;

/// <summary>Writes security events to SQLite and to the structured ILogger pipeline. Never throws for storage problems.</summary>
public sealed class LoggingService : ILoggingService
{
    private readonly IEventLogRepository _repository;
    private readonly ILogger<LoggingService> _logger;
    private readonly SynchronizationContext? _context = SynchronizationContext.Current;

    public LoggingService(IEventLogRepository repository, ILogger<LoggingService> logger)
    {
        _repository = repository;
        _logger = logger;
    }

    public event EventHandler? EntryWritten;

    public async Task WriteAsync(SecurityEventType type, EventSeverity severity, string message, string? details = null, CancellationToken ct = default)
    {
        var level = severity switch { EventSeverity.Error => LogLevel.Error, EventSeverity.Warning => LogLevel.Warning, _ => LogLevel.Information };
        _logger.Log(level, "{EventType}: {Message}", type, message);

        try
        {
            await _repository.AddAsync(new LogEntry(0, DateTime.UtcNow, type, severity, message, details), ct).ConfigureAwait(false);
            UiContext.Post(_context, () => EntryWritten?.Invoke(this, EventArgs.Empty));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Could not persist event {EventType}", type);
        }
    }
}
