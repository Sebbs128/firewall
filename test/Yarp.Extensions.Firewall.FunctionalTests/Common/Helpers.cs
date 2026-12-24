using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Yarp.Extensions.Firewall.FunctionalTests.Common;

public static class Helpers
{
    extension(IHost server)
    {
        public string GetAddress() =>
        server.Services.GetService<IServer>().Features.Get<IServerAddressesFeature>().Addresses.First();
    }
}
