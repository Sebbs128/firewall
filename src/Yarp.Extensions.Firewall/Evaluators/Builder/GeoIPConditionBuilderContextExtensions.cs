using System.Collections.Frozen;

using Yarp.Extensions.Firewall.Configuration;
using Yarp.Extensions.Firewall.GeoIP;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

/// <summary>
/// Extensions for adding MaxMind GeoIP2 Country evaluators
/// </summary>
public static class GeoIPConditionBuilderContextExtensions
{
    extension(ConditionBuilderContext context)
    {
        /// <summary>
        /// Adds an evaluator for countries based on remote client IP address.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="geoIpDbFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddGeoIpAddressEvaluator(GeoIPMatchCondition matchCondition, IGeoIPDatabaseProviderFactory geoIpDbFactory)
        {
            GeoIpAddressEvaluator evaluator = new(
                matchCondition.MatchCountryValues.ToFrozenSet(StringComparer.InvariantCultureIgnoreCase),
                matchCondition.Negate,
                geoIpDbFactory);
            context.RuleConditions.Add(evaluator);
            return context;
        }
    }
}
