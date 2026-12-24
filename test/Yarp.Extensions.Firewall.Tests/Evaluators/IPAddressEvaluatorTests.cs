using System.Net;

using Microsoft.AspNetCore.Http;

using Yarp.Extensions.Firewall.Common.Tests;
using Yarp.Extensions.Firewall.Configuration;
using Yarp.Extensions.Firewall.Evaluators;
using Yarp.Extensions.Firewall.Evaluators.Builder;
using Yarp.Extensions.Firewall.Model;

namespace Yarp.Extensions.Firewall.Tests.Evaluators;

public class IPAddressEvaluatorTests : ConditionExtensionsTestsBase
{
    private readonly IPAddressConditionFactory _ipAddressFactory = new();

    [Fact]
    public void FactoryValidate_ContainsMissingValuesError_WhenMatchIPAddressValuesIsEmpty()
    {
        var evaluatorCondition = new IPAddressMatchCondition();

        var context = new EvaluatorValidationContext();
        _ipAddressFactory.Validate(context, evaluatorCondition);

        Assert.Single(context.Errors, e => e is ArgumentException { Message: "Missing values for IPAddressMatchCondition" });
    }

    [Theory]
    [MemberData(nameof(IPAddressData))]
    public async Task IpAddressEvaluator_ReturnsTrue_WhenRemoteAddressMatchesIPAddressFromList(IReadOnlyList<IPAddress> ipAddresses, IPAddress remoteAddress, string expectedMatch)
    {
        var evaluatorCondition = new IPAddressMatchCondition
        {
            MatchIPAddressValues = [.. ipAddresses.Select(address => address.ToString())],
        };

        var builderContext = ValidateAndBuild(_ipAddressFactory, evaluatorCondition);
        var evaluator = Assert.Single(builderContext.RuleConditions);

        Assert.IsType<IPAddressEvaluator>(evaluator);

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Method = "GET";
        httpContext.Request.Scheme = "http";
        httpContext.Request.Host = new HostString("example.com:3456");
        httpContext.Request.Path = "/";
        httpContext.Connection.RemoteIpAddress = remoteAddress;

        var evalContext = new EvaluationContext(httpContext);

        Assert.True(await evaluator.Evaluate(evalContext, TestContext.Current.CancellationToken));
        Assert.Single(evalContext.MatchedValues, new EvaluatorMatchValue("IpAddress", "Equals", expectedMatch));
    }

    [Theory]
    [MemberData(nameof(IPRangeData))]
    public async Task IpAddressEvaluator_ReturnsTrue_WhenRemoteAddressMatchesIPNetworkFromList(IReadOnlyList<IPNetwork> ipAddressRanges, IPAddress remoteAddress, string expectedMatch)
    {
        var evaluatorCondition = new IPAddressMatchCondition
        {
            MatchIPAddressValues = [.. ipAddressRanges.Select(range => range.ToString())],
        };

        var builderContext = ValidateAndBuild(_ipAddressFactory, evaluatorCondition);
        var evaluator = Assert.Single(builderContext.RuleConditions);

        Assert.IsType<IPAddressEvaluator>(evaluator);

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Method = "GET";
        httpContext.Request.Scheme = "http";
        httpContext.Request.Host = new HostString("example.com:3456");
        httpContext.Request.Path = "/";
        httpContext.Connection.RemoteIpAddress = remoteAddress;

        var evalContext = new EvaluationContext(httpContext);

        Assert.True(await evaluator.Evaluate(evalContext, TestContext.Current.CancellationToken));
        Assert.Single(evalContext.MatchedValues, new EvaluatorMatchValue("IpAddress", "InRange", expectedMatch));
    }

    public static TheoryData<IPAddress[], IPAddress, string> IPAddressData => new()
    {
        {
            [ new([127, 0, 0, 1]) ],
            new([127, 0, 0, 1]),
            "127.0.0.1"
        },
        {
            [ IPAddress.Parse("2001:abcd::1234")],
            IPAddress.Parse("2001:abcd::1234"),
            "2001:abcd::1234"
        }
    };

    public static TheoryData<IPNetwork[], IPAddress, string> IPRangeData => new()
    {
        {
            [ new(new IPAddress([10, 0, 0, 0]), 8) ],
            new([10, 0, 0, 1]),
            "10.0.0.1"
        },
        {
            [ new(IPAddress.Parse("2001:abcd::"), 32)],
            IPAddress.Parse("2001:abcd::1234"),
            "2001:abcd::1234"
        }
    };
}
