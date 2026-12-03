using NetShield.Models;
using NetShield.Utilities;

namespace NetShield.Services;

public sealed record RequestValidationResult(FirewallRuleRequest? Request, IReadOnlyList<string> Errors)
{
    public bool IsValid => Errors.Count == 0;
}

public static class FirewallRuleRequestValidator
{
    public static RequestValidationResult Validate(FirewallRuleRequest request)
    {
        var errors = new List<string>();
        string? address = null, port = null, app = null;

        if (!string.IsNullOrWhiteSpace(request.RemoteAddress))
        {
            if (InputValidator.TryNormalizeAddress(request.RemoteAddress, out var a, out var e)) address = a;
            else errors.Add(e);
        }

        if (!string.IsNullOrWhiteSpace(request.Port))
        {
            if (InputValidator.TryNormalizePort(request.Port, out var p, out var e)) port = p;
            else errors.Add(e);
        }

        if (!string.IsNullOrWhiteSpace(request.ApplicationPath))
        {
            if (InputValidator.TryValidateApplicationPath(request.ApplicationPath, out var a, out var e)) app = a;
            else errors.Add(e);
        }

        if (port is not null && request.Protocol == RuleProtocol.Any)
            errors.Add("Choose TCP or UDP when a port is specified.");

        if (errors.Count == 0 && address is null && port is null && app is null)
            errors.Add("Specify at least one of: IP address, port or application. A rule with no filter would affect all traffic.");

        return errors.Count == 0
            ? new RequestValidationResult(request with { RemoteAddress = address, Port = port, ApplicationPath = app }, errors)
            : new RequestValidationResult(null, errors);
    }
}
