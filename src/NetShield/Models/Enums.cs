namespace NetShield.Models;

public enum RuleDirection { Inbound, Outbound }

public enum RuleAction { Allow, Block }

public enum RuleProtocol { Any, Tcp, Udp }

public enum EventSeverity { Info, Warning, Error }

public enum SecurityEventType
{
    ApplicationStarted,
    MonitoringStarted,
    FirewallRuleCreated,
    FirewallRuleUpdated,
    FirewallRuleEnabledChanged,
    FirewallRuleDeleted,
    IpBlocked,
    PortBlocked,
    FirewallStatusChanged,
    PermissionError,
    ApplicationError,
    LogsCleared
}

/// <summary>Values match the MIB_TCP_STATE enumeration used by iphlpapi.dll.</summary>
public enum TcpConnectionState
{
    Closed = 1,
    Listen = 2,
    SynSent = 3,
    SynReceived = 4,
    Established = 5,
    FinWait1 = 6,
    FinWait2 = 7,
    CloseWait = 8,
    Closing = 9,
    LastAck = 10,
    TimeWait = 11,
    DeleteTcb = 12
}

public enum AddRuleMode { General, BlockIp, BlockPort }

public enum StatusLevel { Unknown, Good, Warning, Bad }
