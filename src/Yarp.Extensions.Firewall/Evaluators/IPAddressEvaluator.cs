using System.Net;
using System.Net.Sockets;

using Yarp.Extensions.Firewall.Model;
using Yarp.Extensions.Firewall.Utilities;

namespace Yarp.Extensions.Firewall.Evaluators;

/// <summary>
/// Evaluates the remote IP address from the HTTP request against individual IP addresses and IP ranges.
/// </summary>
/// <inheritdoc/>
public sealed class IPAddressEvaluator(IReadOnlySet<IPAddress> ipAddresses, IReadOnlySet<IPNetwork> ipRanges, bool negate)
    : ConditionEvaluator(negate)
{
    /// <summary>
    /// IP addresses to match against.
    /// </summary>
    public IReadOnlySet<IPAddress> IpAddresses { get; } = ipAddresses;

    /// <summary>
    /// IP address ranges to match against.
    /// </summary>
    public IReadOnlySet<IPNetwork> IpRanges { get; } = ipRanges;

    /// <inheritdoc/>
    public override ValueTask<bool> Evaluate(EvaluationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        var isMatch = false;

        var clientAddress = context.HttpContext.Connection.RemoteIpAddress;

        if (clientAddress is not null)
        {
            if (IpAddresses.Contains(clientAddress))
            {
                isMatch = true;
                context.MatchedValues.Add(new EvaluatorMatchValue(
                    MatchVariableName: "IpAddress",
                    OperatorName: "Equals",
                    MatchVariableValue: clientAddress.ToString()));
            }
            else
            {
                var addressAsNetwork = ConvertToSingleAddressRange(clientAddress);

                if (IpRanges.Contains(addressAsNetwork, IPNetworkContainsComparer.Default))
                {
                    isMatch = true;
                    context.MatchedValues.Add(new EvaluatorMatchValue(
                        MatchVariableName: "IpAddress",
                        OperatorName: "InRange",
                        MatchVariableValue: clientAddress.ToString()));
                }
            }
        }

        //return Negate ? !isMatch : isMatch; // this is equivalent to a XOR, which is the ^ bool operator
        return ValueTask.FromResult(Negate ^ isMatch);
    }

    private static IPNetwork ConvertToSingleAddressRange(IPAddress ipAddress) => ipAddress.AddressFamily switch
    {
        AddressFamily.InterNetwork => new(ipAddress, 32),
        AddressFamily.InterNetworkV6 => new(ipAddress, 128),
        _ => throw new InvalidOperationException("Only IP versions 4 and 6 are supported.")
    };
}
