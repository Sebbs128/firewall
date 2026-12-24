using Yarp.Extensions.Firewall.Utilities;

namespace Yarp.Extensions.Firewall.Configuration;

/// <summary>
/// Describes a condition for IP address matching.
/// </summary>
public sealed record IPAddressMatchCondition : MatchCondition, IEquatable<IPAddressMatchCondition>
{
    /// <inheritdoc/>
    public override ConditionMatchType MatchType => ConditionMatchType.IPAddress;

    /// <summary>
    /// The IP addresses this condition matches, either as a individual addresses, or ranges in CIDR notation
    /// </summary>
    public IReadOnlyList<string> MatchIPAddressValues { get; init; } = [];

    /// <inheritdoc/>
    public bool Equals(IPAddressMatchCondition? other)
    {
        return other is not null
            && base.Equals(other)
            && CollectionEqualityHelper.Equals(MatchIPAddressValues, other.MatchIPAddressValues, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        return HashCode.Combine(
            base.GetHashCode(),
            CollectionEqualityHelper.GetHashCode(MatchIPAddressValues, StringComparer.OrdinalIgnoreCase));
    }
}
