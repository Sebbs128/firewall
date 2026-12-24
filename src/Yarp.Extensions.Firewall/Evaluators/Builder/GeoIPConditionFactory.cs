using Yarp.Extensions.Firewall.Configuration;
using Yarp.Extensions.Firewall.GeoIP;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

internal sealed class GeoIPConditionFactory(IGeoIPDatabaseProviderFactory geoIpDbFactory) : IConditionFactory
{
    private readonly IGeoIPDatabaseProviderFactory _geoIpDbFactory = geoIpDbFactory;

    public bool Validate(EvaluatorValidationContext context, MatchCondition condition)
    {
        if (condition is GeoIPMatchCondition)
        {
            try
            {
                if (_geoIpDbFactory.GetCurrent() is null)
                {
                    context.Errors.Add(new InvalidDataException("A GeoIP database provider could not be created. Is it configured correctly?"));
                }
            }
            catch (Exception ex)
            {
                context.Errors.Add(ex);
            }

            return true;
        }

        return false;
    }

    public bool Build(ConditionBuilderContext context, MatchCondition condition)
    {
        if (condition is GeoIPMatchCondition geoIPMatchCondition)
        {
            context.AddGeoIpAddressEvaluator(geoIPMatchCondition, _geoIpDbFactory);

            return true;
        }

        return false;
    }
}
