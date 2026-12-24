using System.Net;
using System.Net.Sockets;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

/// <summary>
/// Helper methods for validation and building IP address conditions.
/// </summary>
public static class IPAddressHelpers
{
    private const StringSplitOptions SplitOptions = StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries;

    /// <summary>
    /// Checks if the given <see cref="string"/> is a CIDR range.
    /// </summary>
    /// <param name="context">The context to add any generated errors to.</param>
    /// <param name="rawIpAddressRange"></param>
    public static void TryParseCidrRange(EvaluatorValidationContext context, string? rawIpAddressRange)
    {
        if (string.IsNullOrWhiteSpace(rawIpAddressRange))
        {
            context.Errors.Add(new InvalidOperationException("The value is empty"));
            return;
        }

        var components = rawIpAddressRange.Split('/', SplitOptions);
        if (components.Length != 2)
        {
            context.Errors.Add(new InvalidOperationException($"The value does not contain a CIDR range: {rawIpAddressRange}"));
        }
        else
        {
            if (!IPAddress.TryParse(components[0], out var ipAddress))
            {
                context.Errors.Add(new InvalidOperationException($"The value does not contain a valid IP address: {components[0]}"));
            }

            var (min, max) = ipAddress?.AddressFamily switch
            {
                AddressFamily.InterNetwork => (Min: 0, Max: 32),
                AddressFamily.InterNetworkV6 => (Min: 0, Max: 128),
                _ => (Min: 0, Max: 0) // using Max of 0 to ensure the check on the range will always fail if ipAddress isn't v4 or v6
            };

            if (!int.TryParse(components[1], out var mask) || mask < min || mask > max)
            {
                context.Errors.Add(new InvalidOperationException($"The value does not contain a valid CIDR mask: {components[1]}"));
            }
        }
    }

    /// <summary>
    /// Checks if the given <see cref="string"/> is an IP address.
    /// </summary>
    /// <param name="context">The context to add any generated errors to.</param>
    /// <param name="rawIpAddress"></param>
    public static void TryParseIpAddress(EvaluatorValidationContext context, string? rawIpAddress)
    {
        if (string.IsNullOrWhiteSpace(rawIpAddress))
        {
            context.Errors.Add(new InvalidOperationException("The value is empty"));
            return;
        }

        if (!IPAddress.TryParse(rawIpAddress, out var ipAddress))
        {
            context.Errors.Add(new InvalidOperationException($"The value does not contain a valid IP address: {rawIpAddress}"));
        }
        else if (ipAddress.AddressFamily is not AddressFamily.InterNetwork and not AddressFamily.InterNetworkV6)
        {
            context.Errors.Add(new InvalidOperationException($"The value does not contain a valid IPv4 or IPv6 address: {rawIpAddress}"));
        }
    }
}
