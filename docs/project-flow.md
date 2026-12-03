# NetShield — Project Flow

Two diagrams: the runtime **execution flow** (what happens, in order, including failures) and the **layered architecture** (who talks to whom).

## 1. Execution flow

```mermaid
flowchart TD
    A([User starts NetShield]) --> B["Build dependency-injection container<br/>(services, ViewModels)"]
    B --> C["Open SQLite database<br/>%LocalAppData%/NetShield/netshield.db"]
    C -->|fails| C1["Warn user: continue without<br/>persistent logs"]
    C -->|ok| D
    C1 --> D["Check environment:<br/>is the process elevated (administrator)?"]
    D -->|no| D1["Show banner: monitoring works,<br/>rule changes need administrator"]
    D -->|yes| E
    D1 --> E["Show main window<br/>and Dashboard"]
    E --> F["Start 3 background loops<br/>(one CancellationToken)"]

    F --> G1["Firewall state loop (5 s)"]
    F --> G2["Traffic loop (1 s)"]
    F --> G3["Connection loop (3 s)"]

    G1 --> H1["COM: HNetCfg.FwPolicy2<br/>read FirewallEnabled per profile<br/>and list NetShield-owned rules"]
    H1 -->|COM or permission error| H2["Status = Unavailable + reason<br/>(never a fake ON)"]
    H1 -->|ok| H3["Compare with previous status;<br/>log FirewallStatusChanged if different"]

    G2 --> I1["Read adapter byte counters<br/>(System.Net.NetworkInformation)"]
    I1 --> I2["speed = (bytes_now - bytes_before) / seconds<br/>negative delta clamps to 0"]
    I2 --> I3["Append to 2-minute history,<br/>read TCP/UDP/ICMP packet counters"]

    G3 --> J1["GetExtendedTcpTable (iphlpapi.dll)<br/>IPv4 + IPv6"]
    J1 --> J2["Resolve process name from PID<br/>else 'Unavailable'"]

    H2 --> UI
    H3 --> UI
    I3 --> UI
    J2 --> UI["Services raise events on the UI thread;<br/>ViewModels rebuild; WPF bindings update the screen"]

    UI --> K{"User creates a rule<br/>(Add rule / Block IP / Block port)"}
    K --> L["Input validation:<br/>IP/CIDR, port or range, .exe path,<br/>at least one filter, port needs TCP/UDP"]
    L -->|invalid| L1["Show errors in dialog;<br/>nothing sent to Windows"]
    L -->|valid| M{"Elevated?"}
    M -->|no| M1["PermissionDenied: explain how to<br/>restart as administrator;<br/>log PermissionError"]
    M -->|yes| N["FirewallService builds rule<br/>name NetShield_xxxxxxxx_..., group NetShield"]
    N --> O["Windows Defender Firewall:<br/>Rules.Add(rule) via COM"]
    O -->|COM error| O1["Translate error; log ApplicationError;<br/>return failure to user"]
    O -->|ok| P["Verify: read rule back by name and compare<br/>direction, action, protocol, port, address, enabled"]
    P -->|mismatch| P1["Remove the rule again (rollback);<br/>report VerificationFailed"]
    P -->|match| Q["Write audit event to SQLite<br/>(IpBlocked / PortBlocked / FirewallRuleCreated)"]
    Q --> R["Refresh firewall state"]
    R --> UI

    S["User deletes / disables / edits a rule"] --> T{"Confirmation dialog<br/>(delete only)"}
    T -->|no| U([Nothing changes])
    T -->|yes| V{"Name starts with NetShield_<br/>AND group is NetShield?"}
    V -->|no| V1["Refuse: NotManagedByNetShield"]
    V -->|yes| O

    W([User closes the app]) --> X["Cancel token; loops end;<br/>dispose services"]
```

## 2. Architecture

```mermaid
flowchart LR
    subgraph UI["WPF UI (Views, XAML)"]
        V1["Dashboard / Live Traffic / Connections"]
        V2["Firewall Rules / Blocked List"]
        V3["Logs / Settings / Add-rule dialog"]
    end

    subgraph VM["ViewModels (MVVM)"]
        M1["Dashboard, LiveTraffic, Connections VMs"]
        M2["FirewallRules, BlockedList, AddRule VMs"]
        M3["Logs, Settings, Main VMs"]
    end

    subgraph APP["Application services"]
        S1["FirewallRuleManager<br/>(validate, execute, audit, refresh)"]
        S2["FirewallStateService<br/>(status + rules cache)"]
        S3["NetworkMonitorService"]
        S4["ConnectionService"]
        S5["LoggingService"]
    end

    subgraph WIN["Windows APIs"]
        W1["FirewallService<br/>HNetCfg.FwPolicy2 / FWRule (COM)<br/>Windows Defender Firewall"]
        W2["NetworkInterface statistics<br/>IPGlobalProperties"]
        W3["iphlpapi.dll<br/>GetExtendedTcpTable"]
    end

    subgraph DB["Persistence"]
        D1["EventLogRepository"]
        D2[("SQLite<br/>netshield.db")]
    end

    UI -- "data binding / commands" --> VM
    M2 -- "create / edit / delete" --> S1
    M1 -- "read state" --> S2
    M1 --> S3
    M1 --> S4
    M3 --> D1
    S1 --> W1
    S1 --> S5
    S1 --> S2
    S2 --> W1
    S3 --> W2
    S4 --> W3
    S5 --> D1
    D1 --> D2
    S2 -. "events" .-> VM
    S3 -. "events" .-> VM
    S4 -. "events" .-> VM
```
