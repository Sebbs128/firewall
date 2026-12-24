using Microsoft.Extensions.DependencyInjection;

using Yarp.Extensions.Firewall.Management;

namespace Yarp.Extensions.Firewall.Configuration;

/// <summary>
/// Extensions for <see cref="IFirewallBuilder"/> used to register firewall configurations.
/// </summary>
public static class InMemoryConfigProviderExtensions
{
    extension(IFirewallBuilder builder)
    {
        /// <summary>
        /// Adds an InMemoryConfigProvider
        /// </summary>
        /// <param name="firewalls"></param>
        /// <param name="componentExtensions"></param>
        /// <returns></returns>
        public IFirewallBuilder LoadFromMemory(IReadOnlyList<RouteFirewallConfig> firewalls, IDictionary<Type, object> componentExtensions)
        {
            builder.Services.AddSingleton(new InMemoryConfigProvider(firewalls, componentExtensions));
            builder.Services.AddSingleton<IFirewallConfigProvider>(sp => sp.GetRequiredService<InMemoryConfigProvider>());
            return builder;
        }
    }
}
