using System.Net;

using Yarp.Extensions.Firewall.Configuration;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

/// <summary>
/// Extensions for adding IP address evaluators
/// </summary>
public static class IPAddressConditionBuilderContextExtensions
{
    /// <summary>
    /// Adds an evaluator for remote client IP addresses.
    /// </summary>
    /// <param name="context"></param>
    /// <param name="matchCondition"></param>
    /// <param name="ipAddresses"></param>
    /// <returns></returns>
    public static ConditionBuilderContext AddIpAddressEvaluator(this ConditionBuilderContext context, IPAddressMatchCondition matchCondition, IReadOnlySet<IPAddress> ipAddresses, IReadOnlySet<IPNetwork> ipRanges)
    {
        IPAddressEvaluator evaluator = new(
            ipAddresses,
            ipRanges,
            matchCondition.Negate);
        context.RuleConditions.Add(evaluator);
        return context;
    }
}
