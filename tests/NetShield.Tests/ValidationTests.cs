using NetShield.Models;
using NetShield.Services;
using NetShield.Utilities;
using Xunit;

namespace NetShield.Tests;

public class InputValidatorTests
{
    [Theory]
    [InlineData("203.0.113.5", "203.0.113.5")]
    [InlineData(" 10.0.0.0/8 ", "10.0.0.0/8")]
    [InlineData("2001:db8::1", "2001:db8::1")]
    [InlineData("2001:db8::/32", "2001:db8::/32")]
    public void Address_valid(string input, string expected)
    {
        Assert.True(InputValidator.TryNormalizeAddress(input, out var normalized, out _));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("1")]
    [InlineData("1.2.3")]
    [InlineData("256.1.1.1")]
    [InlineData("abc")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("0.0.0.0")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/0")]
    [InlineData("10.0.0.0/x")]
    [InlineData("fe80::1%12")]
    [InlineData("1.2.3.4; calc.exe")]
    public void Address_invalid(string input)
    {
        Assert.False(InputValidator.TryNormalizeAddress(input, out _, out var error));
        Assert.False(string.IsNullOrEmpty(error));
    }

    [Theory]
    [InlineData("80", "80")]
    [InlineData(" 65535 ", "65535")]
    [InlineData("8000-8100", "8000-8100")]
    public void Port_valid(string input, string expected)
    {
        Assert.True(InputValidator.TryNormalizePort(input, out var normalized, out _));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("65536")]
    [InlineData("-1")]
    [InlineData("80-")]
    [InlineData("100-50")]
    [InlineData("80-80")]
    [InlineData("http")]
    [InlineData("80,443")]
    public void Port_invalid(string input) =>
        Assert.False(InputValidator.TryNormalizePort(input, out _, out _));

    [Theory]
    [InlineData("")]
    [InlineData("notepad.exe")]
    [InlineData("C:\\definitely\\missing\\app.exe")]
    public void ApplicationPath_invalid(string input) =>
        Assert.False(InputValidator.TryValidateApplicationPath(input, out _, out _));
}

public class FirewallRuleRequestValidatorTests
{
    [Fact]
    public void Rejects_rule_without_any_filter()
    {
        var result = FirewallRuleRequestValidator.Validate(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any));
        Assert.False(result.IsValid);
    }

    [Fact]
    public void Rejects_port_without_protocol()
    {
        var result = FirewallRuleRequestValidator.Validate(new FirewallRuleRequest(RuleDirection.Inbound, RuleAction.Block, RuleProtocol.Any, Port: "445"));
        Assert.False(result.IsValid);
    }

    [Fact]
    public void Normalises_valid_request()
    {
        var result = FirewallRuleRequestValidator.Validate(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Tcp, " 203.0.113.5 ", " 443 "));
        Assert.True(result.IsValid);
        Assert.Equal("203.0.113.5", result.Request!.RemoteAddress);
        Assert.Equal("443", result.Request.Port);
    }

    [Fact]
    public void Reports_bad_address_without_the_generic_filter_error()
    {
        var result = FirewallRuleRequestValidator.Validate(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any, "nope"));
        Assert.Single(result.Errors);
    }
}

public class FirewallNamingTests
{
    [Fact]
    public void Generated_names_are_recognised_as_managed()
    {
        var name = FirewallNaming.CreateName(new FirewallRuleRequest(RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any, "2001:db8::/32"));
        Assert.StartsWith(FirewallNaming.Prefix, name);
        Assert.DoesNotContain(':', name);
        Assert.DoesNotContain('/', name);
        Assert.True(FirewallNaming.IsManaged(name, FirewallNaming.Group));
    }

    [Theory]
    [InlineData("NetShield_abc", "Other")]
    [InlineData("NetShield_abc", null)]
    [InlineData("Core Networking - DNS", "NetShield")]
    [InlineData(null, "NetShield")]
    public void Foreign_rules_are_not_managed(string? name, string? group) =>
        Assert.False(FirewallNaming.IsManaged(name, group));
}

public class AddressNormalizerTests
{
    [Theory]
    [InlineData("203.0.113.5/255.255.255.255", "203.0.113.5")]
    [InlineData("10.0.0.0/255.0.0.0", "10.0.0.0/8")]
    [InlineData("2001:db8::1/128", "2001:db8::1")]
    [InlineData("1.1.1.1,8.8.8.8", "1.1.1.1, 8.8.8.8")]
    [InlineData("*", null)]
    [InlineData("", null)]
    public void FromWindows(string input, string? expected) =>
        Assert.Equal(expected, AddressNormalizer.FromWindows(input));
}

public class FirewallRuleMatcherTests
{
    private static ManagedFirewallRule Block(string address, string? port = null, bool enabled = true) =>
        new("NetShield_x", "", RuleDirection.Outbound, RuleAction.Block, RuleProtocol.Any, address, port, null, enabled);

    [Theory]
    [InlineData("203.0.113.5", "203.0.113.5", true)]
    [InlineData("203.0.113.0/24", "203.0.113.77", true)]
    [InlineData("203.0.113.0/24", "203.0.114.1", false)]
    [InlineData("10.0.0.0/9", "10.127.255.255", true)]
    [InlineData("10.0.0.0/9", "10.128.0.1", false)]
    [InlineData("2001:db8::/32", "2001:db8:1::5", true)]
    [InlineData("2001:db8::/32", "2001:db9::1", false)]
    public void Matches_addresses_and_ranges(string ruleAddress, string remote, bool expected) =>
        Assert.Equal(expected, FirewallRuleMatcher.IsBlockedByRule(System.Net.IPAddress.Parse(remote), new[] { Block(ruleAddress) }));

    [Fact]
    public void Ignores_disabled_and_port_restricted_rules()
    {
        var ip = System.Net.IPAddress.Parse("203.0.113.5");
        Assert.False(FirewallRuleMatcher.IsBlockedByRule(ip, new[] { Block("203.0.113.5", enabled: false) }));
        Assert.False(FirewallRuleMatcher.IsBlockedByRule(ip, new[] { Block("203.0.113.5", port: "443") }));
    }
}

public class FormattingTests
{
    [Theory]
    [InlineData(0, 0)]
    [InlineData(1000, 100)]
    public void Speed_is_delta_over_time(long delta, double expected) =>
        Assert.Equal(expected, TrafficCalculator.BytesPerSecond(5000, 5000 + delta, delta == 0 ? 1 : 10));

    [Fact]
    public void Speed_never_goes_negative_when_counters_reset() =>
        Assert.Equal(0, TrafficCalculator.BytesPerSecond(9000, 100, 1));

    [Fact]
    public void Speed_is_zero_for_non_positive_interval() =>
        Assert.Equal(0, TrafficCalculator.BytesPerSecond(0, 100, 0));

    [Fact]
    public void Bytes_are_scaled() =>
        Assert.Contains("KB", ByteFormatter.FormatBytes(2048));
}
