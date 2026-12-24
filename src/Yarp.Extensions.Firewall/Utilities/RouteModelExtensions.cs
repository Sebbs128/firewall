using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Model;

namespace Yarp.Extensions.Firewall.Utilities;

internal static class RouteModelExtensions
{
    extension(RouteModel model)
    {
        internal bool HasConfigChanged(RouteConfig newConfig)
        {
            return !model.Config.Equals(newConfig);
        }
    }
}
