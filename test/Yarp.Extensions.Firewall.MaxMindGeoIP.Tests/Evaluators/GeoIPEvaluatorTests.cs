using System.Net;

using MaxMind.GeoIP2;

using Microsoft.AspNetCore.Http;

using NSubstitute;

using Yarp.Extensions.Firewall.Common.Tests;
using Yarp.Extensions.Firewall.Configuration;
using Yarp.Extensions.Firewall.Evaluators;
using Yarp.Extensions.Firewall.Evaluators.Builder;
using Yarp.Extensions.Firewall.GeoIP;
using Yarp.Extensions.Firewall.MaxMindGeoIP.Tests.Common;
using Yarp.Extensions.Firewall.Model;

namespace Yarp.Extensions.Firewall.MaxMindGeoIP.Tests.Evaluators;

public class GeoIPEvaluatorTests : ConditionExtensionsTestsBase
{
    private readonly GeoIPConditionFactory _geoIPConditionFactory;

    public GeoIPEvaluatorTests()
    {
        var dbReader = new DatabaseReader(TestResources.GetGeoIPDatabasePath("GeoLite2-Country.mmdb"));
        var tokenSource = new CancellationTokenSource();
        var provider = new GeoIPDatabaseProvider(dbReader, tokenSource.Token);
        var providerFactory = Substitute.For<IGeoIPDatabaseProviderFactory>();
        providerFactory.GetCurrent().Returns(provider);

        _geoIPConditionFactory = new GeoIPConditionFactory(providerFactory);
    }

    [Theory]
    [MemberData(nameof(IPAddressData))]
    public async Task GeoIPAddressEvaluator_ReturnsTrue_WhenMatches(IReadOnlyList<string> countries, IPAddress remoteAddress, string expectedMatch)
    {
        var evaluatorCondition = new GeoIPMatchCondition
        {
            MatchCountryValues = countries,
        };

        var builderContext = ValidateAndBuild(_geoIPConditionFactory, evaluatorCondition);
        var evaluator = Assert.Single(builderContext.RuleConditions);

        Assert.IsType<GeoIpAddressEvaluator>(evaluator);

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Method = "GET";
        httpContext.Request.Scheme = "http";
        httpContext.Request.Host = new HostString("example.com:3456");
        httpContext.Request.Path = "/";
        httpContext.Connection.RemoteIpAddress = remoteAddress;

        var evalContext = new EvaluationContext(httpContext);

        Assert.True(await evaluator.Evaluate(evalContext, TestContext.Current.CancellationToken));
        Assert.Single(evalContext.MatchedValues, new EvaluatorMatchValue("GeoIPAddress", "Equals", expectedMatch));
    }

    public static TheoryData<string[], IPAddress, string> IPAddressData => new()
    {
        {
            [ "United Kingdom" ],
            new IPAddress([81, 2, 69, 160]),
            "United Kingdom"
        }
    };
}
