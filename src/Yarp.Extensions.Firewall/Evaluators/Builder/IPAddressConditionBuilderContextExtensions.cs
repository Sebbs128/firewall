using System.Collections.Frozen;
using System.Net;

using Yarp.Extensions.Firewall.Configuration;
using Yarp.Extensions.Firewall.Utilities;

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
    /// <param name="ipRanges"></param>
    /// <returns></returns>
    public static ConditionBuilderContext AddIpAddressEvaluator(this ConditionBuilderContext context, IPAddressMatchCondition matchCondition, IReadOnlyList<IPAddress> ipAddresses, IReadOnlyList<IPNetwork> ipRanges)
    {
        IPAddressEvaluator evaluator = new(
            ipAddresses.ToFrozenSet(),
            ipRanges.ToFrozenSet(IPNetworkContainsComparer.Default),
            matchCondition.Negate);
        context.RuleConditions.Add(evaluator);
        return context;
    }
}
