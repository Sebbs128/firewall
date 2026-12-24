using System.Diagnostics;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;

namespace Yarp.Extensions.Firewall.Utilities;

internal static class Observability
{
    public static readonly ActivitySource FirewallActivitySource = new("Yarp.Extensions.Firewall");

    extension(HttpContext context)
    {
        public Activity? GetFirewallActivity()
        {
            return context.Features[typeof(FirewallActivity)] as Activity;
        }

        public void SetFirewallActivity(Activity? activity)
        {
            if (activity is not null)
            {
                activity.SetTag("firewall.host", context.Request.Host);
                activity.SetTag("firewall.request_uri", context.Request.GetEncodedUrl());
                activity.SetTag("firewall.remote_ip", context.Connection.RemoteIpAddress);
                activity.SetTag("firewall.client_port", context.Connection.RemotePort);
                activity.SetTag("firewall.tracking_ref", context.TraceIdentifier);

                context.Features[typeof(FirewallActivity)] = activity;
            }
        }
    }

    extension(Activity activity)
    {
        public void AddError(string message, string description)
        {
            if (activity is not null)
            {
                var tagsCollection = new ActivityTagsCollection
            {
                { "error", message },
                { "description", description }
            };

                activity.AddEvent(new ActivityEvent("Error", default, tagsCollection));
            }
        }
    }

    private class FirewallActivity
    {
    }
}
