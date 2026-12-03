namespace NetShield.Models;

/// <summary>What the user asks for. Validated and normalised before it reaches Windows.</summary>
public sealed record FirewallRuleRequest(
    RuleDirection Direction,
    RuleAction Action,
    RuleProtocol Protocol,
    string? RemoteAddress = null,
    string? Port = null,
    string? ApplicationPath = null);

/// <summary>A Windows Firewall rule owned by NetShield, as read back from Windows.</summary>
public sealed record ManagedFirewallRule(
    string Name,
    string Description,
    RuleDirection Direction,
    RuleAction Action,
    RuleProtocol Protocol,
    string? RemoteAddress,
    string? Port,
    string? ApplicationPath,
    bool IsEnabled)
{
    public string AddressDisplay => RemoteAddress ?? "Any";
    public string PortDisplay => Port ?? "Any";
    public string ApplicationDisplay => ApplicationPath ?? "Any";
    public string StateDisplay => IsEnabled ? "Enabled" : "Disabled";
    public string ProtocolDisplay => Protocol == RuleProtocol.Any ? "Any" : Protocol.ToString().ToUpperInvariant();

    public FirewallRuleRequest ToRequest() =>
        new(Direction, Action, Protocol, RemoteAddress, Port, ApplicationPath);
}

public sealed record FirewallStatus(
    bool IsAvailable,
    bool DomainEnabled,
    bool PrivateEnabled,
    bool PublicEnabled,
    string? Error)
{
    public static FirewallStatus Unavailable(string error) => new(false, false, false, false, error);

    public bool AllProfilesEnabled => IsAvailable && DomainEnabled && PrivateEnabled && PublicEnabled;
    public bool AnyProfileEnabled => IsAvailable && (DomainEnabled || PrivateEnabled || PublicEnabled);

    public string Summary =>
        !IsAvailable ? "Unavailable" :
        AllProfilesEnabled ? "Active" :
        AnyProfileEnabled ? "Partially active" : "Disabled";

    public StatusLevel Level =>
        !IsAvailable ? StatusLevel.Unknown :
        AllProfilesEnabled ? StatusLevel.Good :
        AnyProfileEnabled ? StatusLevel.Warning : StatusLevel.Bad;

    public string Details => !IsAvailable
        ? Error ?? "Windows Firewall information could not be read."
        : $"Domain: {OnOff(DomainEnabled)}  ·  Private: {OnOff(PrivateEnabled)}  ·  Public: {OnOff(PublicEnabled)}";

    private static string OnOff(bool value) => value ? "On" : "Off";
}

public enum FirewallFailure
{
    PermissionDenied,
    InvalidRequest,
    NotFound,
    NotManagedByNetShield,
    VerificationFailed,
    Unavailable
}

public sealed class FirewallOperationException : Exception
{
    public FirewallOperationException(FirewallFailure failure, string message, Exception? inner = null)
        : base(message, inner) => Failure = failure;

    public FirewallFailure Failure { get; }
}

public sealed record OperationResult(bool Succeeded, string Message, ManagedFirewallRule? Rule = null)
{
    public static OperationResult Success(string message, ManagedFirewallRule? rule = null) => new(true, message, rule);
    public static OperationResult Failure(string message) => new(false, message);
}
