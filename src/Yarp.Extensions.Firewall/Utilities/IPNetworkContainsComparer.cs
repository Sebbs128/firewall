using System.Diagnostics.CodeAnalysis;

namespace Yarp.Extensions.Firewall.Utilities;

/// <summary>
/// Compares <see cref="IPNetworkWrapper"/>s by checking if they overlap.
/// </summary>
public sealed class IPNetworkContainsComparer : IEqualityComparer<IPNetwork>
{
    /// <summary>
    /// Gets a cached default instance of the <see cref="IPNetworkContainsComparer"/>.
    /// </summary>
    public static IPNetworkContainsComparer Default { get; } = new();

    /// <summary>
    /// Indicates whether one CIDR range contains the base address of another CIDR range.
    /// </summary>
    /// <param name="x"></param>
    /// <param name="y"></param>
    /// <returns></returns>
#if NET8_0_OR_GREATER
    public bool Equals(IPNetwork x, IPNetwork y) =>
        x.PrefixLength < y.PrefixLength
            ? x.Contains(y.BaseAddress)
            : y.Contains(x.BaseAddress);
#else
    public bool Equals(IPNetwork? x, IPNetwork? y) => (x, y) switch
    {
        (null, null) => true,
        (null, _) or (_, null) => false,
        _ => x.PrefixLength < y.PrefixLength
            ? x.Contains(y.BaseAddress)
            : y.Contains(x.BaseAddress)
    };
#endif

    /// <inheritdoc/>
    public int GetHashCode([DisallowNull] IPNetwork obj) => obj.BaseAddress.GetHashCode();
}
