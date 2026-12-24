using Yarp.Extensions.Firewall.Utilities;

namespace Yarp.Extensions.Firewall.Configuration;

/// <summary>
/// Describes a condition for MaxMind GeoIP2 Country-based matching.
/// </summary>
public sealed record GeoIPMatchCondition : MatchCondition, IEquatable<GeoIPMatchCondition>
{
    /// <inheritdoc/>
    public override ConditionMatchType MatchType => ConditionMatchType.GeoIP;

    /// <summary>
    /// List of country names to match for the condition.
    /// </summary>
    public IReadOnlyList<string> MatchCountryValues { get; init; } = [];

    /// <inheritdoc/>
    public bool Equals(GeoIPMatchCondition? other)
    {
        return other is not null
            && base.Equals(other)
            && CollectionEqualityHelper.Equals(MatchCountryValues, other.MatchCountryValues);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        return HashCode.Combine(
            base.GetHashCode(),
            CollectionEqualityHelper.GetHashCode(MatchCountryValues));
    }
}
