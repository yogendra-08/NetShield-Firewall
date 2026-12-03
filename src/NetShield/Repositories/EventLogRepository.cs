using System.Globalization;
using NetShield.Models;
using NetShield.Services;

namespace NetShield.Repositories;

public interface IEventLogRepository
{
    Task AddAsync(LogEntry entry, CancellationToken ct = default);
    Task<IReadOnlyList<LogEntry>> QueryAsync(LogQuery query, CancellationToken ct = default);
    Task<int> ClearAsync(CancellationToken ct = default);
}

public sealed class EventLogRepository : IEventLogRepository
{
    private readonly IDatabaseService _database;

    public EventLogRepository(IDatabaseService database) => _database = database;

    public async Task AddAsync(LogEntry entry, CancellationToken ct = default)
    {
        await using var connection = _database.CreateConnection();
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO events (timestamp_utc, event_type, severity, message, details) VALUES ($ts, $type, $sev, $msg, $details)";
        command.Parameters.AddWithValue("$ts", entry.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$type", entry.Type.ToString());
        command.Parameters.AddWithValue("$sev", entry.Severity.ToString());
        command.Parameters.AddWithValue("$msg", entry.Message);
        command.Parameters.AddWithValue("$details", (object?)entry.Details ?? DBNull.Value);
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<LogEntry>> QueryAsync(LogQuery query, CancellationToken ct = default)
    {
        await using var connection = _database.CreateConnection();
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();

        var where = new List<string>();
        if (query.Type is not null)
        {
            where.Add("event_type = $type");
            command.Parameters.AddWithValue("$type", query.Type.Value.ToString());
        }
        if (!string.IsNullOrWhiteSpace(query.SearchText))
        {
            where.Add("(message LIKE $pattern ESCAPE '\\' OR details LIKE $pattern ESCAPE '\\')");
            var escaped = query.SearchText.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
            command.Parameters.AddWithValue("$pattern", $"%{escaped}%");
        }

        command.CommandText =
            "SELECT id, timestamp_utc, event_type, severity, message, details FROM events" +
            (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : string.Empty) +
            " ORDER BY id DESC LIMIT $limit";
        command.Parameters.AddWithValue("$limit", Math.Clamp(query.Limit, 1, 5000));

        var results = new List<LogEntry>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            results.Add(new LogEntry(
                reader.GetInt64(0),
                DateTime.Parse(reader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                Enum.TryParse<SecurityEventType>(reader.GetString(2), out var type) ? type : SecurityEventType.ApplicationError,
                Enum.TryParse<EventSeverity>(reader.GetString(3), out var severity) ? severity : EventSeverity.Info,
                reader.GetString(4),
                reader.IsDBNull(5) ? null : reader.GetString(5)));
        }
        return results;
    }

    public async Task<int> ClearAsync(CancellationToken ct = default)
    {
        await using var connection = _database.CreateConnection();
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM events";
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
