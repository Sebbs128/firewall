using System.Collections.Frozen;
using System.Net;

using Yarp.Extensions.Firewall.Configuration;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

internal sealed class IPAddressConditionFactory : IConditionFactory
{
    public bool Validate(EvaluatorValidationContext context, MatchCondition condition)
    {
        if (condition is IPAddressMatchCondition ipAddressCondition)
        {
            if (ipAddressCondition.MatchIPAddressValues.Count == 0)
            {
                context.Errors.Add(new ArgumentException("Missing values for IPAddressMatchCondition"));
            }

            foreach (var item in ipAddressCondition.MatchIPAddressValues)
            {
                if (item.Contains('/', StringComparison.OrdinalIgnoreCase))
                {
                    IPAddressHelpers.TryParseCidrRange(context, item);
                }
                else
                {
                    IPAddressHelpers.TryParseIpAddress(context, item);
                }
            }

            return true;
        }

        return false;
    }

    public bool Build(ConditionBuilderContext context, MatchCondition condition)
    {
        if (condition is IPAddressMatchCondition ipAddressCondition)
        {
            var ipAddresses = new List<IPAddress>();
            var ipRanges = new List<IPNetwork>();

            foreach (var item in ipAddressCondition.MatchIPAddressValues)
            {
                if (IPAddress.TryParse(item, out var ipAddress))
                {
                    ipAddresses.Add(ipAddress);
                }
                else if (IPNetwork.TryParse(item, out var ipRange))
                {
                    ipRanges.Add(ipRange);
                }
            }

            context.AddIpAddressEvaluator(ipAddressCondition, ipAddresses.ToFrozenSet(), ipRanges.ToFrozenSet());

            return true;
        }

        return false;
    }
}
