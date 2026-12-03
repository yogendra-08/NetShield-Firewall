using System.IO;
using Microsoft.Data.Sqlite;

namespace NetShield.Services;

public sealed class DatabaseService : IDatabaseService
{
    public DatabaseService(string databasePath) => DatabasePath = databasePath;

    public string DatabasePath { get; }

    public SqliteConnection CreateConnection() =>
        new(new SqliteConnectionStringBuilder { DataSource = DatabasePath, Pooling = false }.ToString());

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var directory = Path.GetDirectoryName(DatabasePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        await using var connection = CreateConnection();
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_events_timestamp ON events (timestamp_utc);
            """;
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
