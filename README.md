# NetShield

**A Windows desktop control panel for Windows Defender Firewall.** Monitor network activity, inspect TCP connections, and manage firewall rules from a single WPF application.

![NetShield dashboard](docs/screenshots/dashboard.png)

## Overview

NetShield brings firewall management and network monitoring into a focused desktop interface. It reads firewall status and connection metadata, visualizes network traffic, and stores security events locally in SQLite.

The application runs without administrator privileges for monitoring. Windows elevation is required only when changing firewall rules.

## Key features

- **Firewall rule management** — Create, edit, enable, disable, and remove inbound or outbound allow/block rules for IP addresses, CIDR ranges, ports, and applications.
- **Owned-rule safeguards** — Only rules with the `NetShield_` name prefix and `NetShield` group are managed. NetShield does not turn Windows Firewall off.
- **Network monitoring** — View adapter traffic, protocol packet counts, and TCP connections with process information.
- **Firewall status** — Read the Domain, Private, and Public profile status from Windows Defender Firewall.
- **Local event log** — Store, search, filter, and clear security events in SQLite.
- **MVVM architecture** — Keep the WPF interface, view models, and application services separated.

## Technology stack

| Area | Technology |
| --- | --- |
| Language and runtime | C#, .NET 8 |
| Desktop UI | WPF, MVVM |
| Persistence | SQLite, Microsoft.Data.Sqlite |
| Windows integration | Windows Firewall COM API, TCP table and network statistics APIs |
| Testing | xUnit |

## Installation

### Requirements

- Windows 10 or 11
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### Build, test, and run

From the repository root, run:

```powershell
dotnet restore
dotnet build -c Release
dotnet test
dotnet run --project src/NetShield
```

Monitoring and viewing rules work without elevation. To create, edit, or delete rules, use **Settings → Restart as administrator** or launch the application from an elevated terminal.

## Project documentation

- [Setup guide](docs/setup-guide.md)
- [Architecture](docs/architecture.md)
- [Project flow and Mermaid diagrams](docs/project-flow.md)
- [Networking concepts](docs/concepts.md)

## Scope and limitations

- Connection information is metadata from the Windows TCP table; NetShield does not capture or inspect packets.
- Protocol statistics are packet counts since boot, not byte totals.
- UDP endpoints are not listed in the connections view.
- Blocked-attempt counts are unavailable unless Windows Firewall auditing is enabled.
- An existing connection may remain active after a rule is added until Windows re-evaluates it.

## License

[MIT](LICENSE)
