# Architecture

## Layers

| Layer | Folder | Responsibility | Knows about |
|---|---|---|---|
| Views | `Views/`, `Controls/`, `Resources/` | XAML only. No logic. | ViewModels (via bindings) |
| ViewModels | `ViewModels/` | Screen state and commands. | Service interfaces |
| Application services | `Services/` | Monitoring loops, rule orchestration, logging. | Windows APIs, repositories |
| Windows integration | `FirewallService`, `TcpTableReader`, `NetworkStatisticsReader` | The only code that touches COM / P/Invoke / `NetworkInterface`. | Windows |
| Persistence | `Repositories/`, `DatabaseService` | SQLite access with parameterised SQL. | `Microsoft.Data.Sqlite` |
| Models / Utilities | `Models/`, `Utilities/` | Records, enums, pure validation and formatting. | nothing |

`App.xaml.cs` is the composition root: it registers everything with `Microsoft.Extensions.DependencyInjection` and starts the monitoring loops.

## Why these choices

* **Single `FirewallRuleManager`** — all rule changes follow one pipeline (validate → Windows → verify → audit → refresh). ViewModels cannot skip a step.
* **`FirewallStateService`** — one cached copy of status and rules shared by Dashboard, Rules, Blocked List and Settings. Avoids four pages each polling COM.
* **Background loops as `IBackgroundMonitor`** — each loop is cancellable through one token. Events are posted to the UI thread through the `SynchronizationContext` captured at construction, so ViewModels never touch the dispatcher.
* **Late-bound COM (`dynamic`)** — no interop assembly to ship; the code only uses documented `INetFwPolicy2` / `INetFwRule` members.
* **Update = add new, verify, then remove old** — if anything fails the original rule is untouched. A side effect is that an edited rule gets a new generated name.
* **No charting package** — `TrafficGraph` draws two polylines itself (about 80 lines).
* **No MVVM toolkit** — `ObservableObject`, `RelayCommand`, `AsyncRelayCommand` are about 100 lines in total.

## Safety rules enforced in code

1. A rule is NetShield's only if its name starts with `NetShield_` **and** its group is `NetShield` (`FirewallNaming.IsManaged`). Listing, editing, enabling, disabling and deleting all check this.
2. The firewall is never switched on or off by NetShield. Status is read-only.
3. No shell commands and no process is started from user input. The only `Process.Start` is the UAC relaunch of NetShield itself.
4. IPs, ports and application paths pass through `InputValidator`; SQL is parameterised.
5. A rule with no filter (which would match all traffic) is rejected.
6. Loopback and unspecified addresses cannot be blocked.
7. Destructive actions (delete, remove all, clear logs) ask for confirmation.

## What NetShield measures — and what it does not

| Area | Source | Notes |
|---|---|---|
| Network statistics | `NetworkInterface.GetIPStatistics` | Bytes per adapter; speed is computed from deltas. |
| Protocol breakdown | `IPGlobalProperties` TCP/UDP/ICMP statistics | **Packet counts since boot**, not bytes. |
| Connection metadata | `GetExtendedTcpTable` | TCP only. State, ports, owning PID. |
| Packet inspection | **Not implemented** | NetShield never reads packet contents. |
| Firewall filtering | Windows Defender Firewall | Done by Windows, not by NetShield. |
| Blocked-attempt count | **Unavailable** | Needs Windows firewall audit logging (event 5152); shown as "Unavailable". |
