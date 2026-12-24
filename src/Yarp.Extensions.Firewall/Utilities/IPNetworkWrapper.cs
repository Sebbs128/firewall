#if !NET8_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

using Microsoft.AspNetCore.HttpOverrides;

namespace Yarp.Extensions.Firewall.Utilities;

/// <summary>
/// Adapter around <see cref="Microsoft.AspNetCore.HttpOverrides.IPNetwork"/>
/// to present the same API shape as .NET 8's System.Net.IPNetwork in .NET 6 and 7 builds of the library.
/// </summary>
/// <remarks>
/// Creates a new instance.
/// </remarks>
/// <param name="prefix"></param>
/// <param name="prefixLength"></param>
public class IPNetworkWrapper(IPAddress prefix, int prefixLength)
    : Microsoft.AspNetCore.HttpOverrides.IPNetwork(prefix, prefixLength)
{

    /// <summary>
    /// Gets the <see cref="IPAddress"/> that represents the prefix of the network.
    /// </summary>
    public IPAddress BaseAddress => Prefix;

    /// <summary>
    /// Converts the instance to a string containing the <see cref="IPNetwork"/>'s CIDR notation.
    /// </summary>
    /// <returns>The <see cref="string"/> containing the <see cref="IPNetwork"/>'s CIDR notation.</returns>
    public override string ToString() => $"{BaseAddress}/{PrefixLength}";

    /// <summary>
    /// Converts a CIDR <see cref="string"/> to an <see cref="IPNetworkWrapper"/> instance.
    /// </summary>
    /// <param name="s">A <see cref="string"/> that defines an IP network in CIDR notation.</param>
    /// <returns>An <see cref="IPNetworkWrapper"/> instance.</returns>
    /// <exception cref="ArgumentNullException">The specified string is <see langword="null"/>.</exception>
    /// <exception cref="FormatException">
    ///     <paramref name="s"/> is not a valid CIDR network string,
    ///     or the address contains non-zero bits after the network prefix.
    /// </exception>
    public static IPNetworkWrapper Parse(string s)
    {
        if (s is null)
        {
            throw new ArgumentNullException(nameof(s));
        }
        return Parse(s.AsSpan());
    }

    /// <summary>
    /// Converts a CIDR character span to an <see cref="IPNetworkWrapper"/> instance.
    /// </summary>
    /// <param name="s">A character span that defines an IP network in CIDR notation.</param>
    /// <returns>An <see cref="IPNetworkWrapper"/> instance.</returns>
    /// <exception cref="FormatException">
    ///     <paramref name="s"/> is not a valid CIDR network string,
    ///     or the address contains non-zero bits after the network prefix.
    /// </exception>
    public static IPNetworkWrapper Parse(ReadOnlySpan<char> s)
    {
        if (!TryParse(s, out var result))
        {
            throw new FormatException("An invalid IP network was specified.");
        }
        return result;
    }

    /// <summary>
    /// Converts the given CIDR string to an <see cref="IPNetworkWrapper"/> instance and
    /// returns a value indicating whether the conversion succeeded.
    /// </summary>
    /// <param name="s">A <see cref="string"/> that defines an IP network in CIDR notation.</param>
    /// <param name="result">When the method returns, contains an <see cref="IPNetworkWrapper"/> instance if the conversion succeeds.</param>
    /// <returns><see langword="true"/> if the conversion was successful; otherwise <see langword="false"/>.</returns>
    public static bool TryParse(string s, [NotNullWhen(true)] out IPNetworkWrapper? result)
    {
        if (s is null)
        {
            result = default;
            return false;
        }
        return TryParse(s.AsSpan(), out result);
    }

    /// <summary>
    /// Converts the given CIDR string to an <see cref="IPNetworkWrapper"/> instance and
    /// returns a value indicating whether the conversion succeeded.
    /// </summary>
    /// <param name="s">A <see cref="string"/> that defines an IP network in CIDR notation.</param>
    /// <param name="result">When the method returns, contains an <see cref="IPNetworkWrapper"/> instance if the conversion succeeds.</param>
    /// <returns><see langword="true"/> if the conversion was successful; otherwise <see langword="false"/>.</returns>
    public static bool TryParse(ReadOnlySpan<char> s, [NotNullWhen(true)] out IPNetworkWrapper? result)
    {
        int separatorIndex = s.LastIndexOf('/');
        if (separatorIndex >= 0)
        {
            var ipAddressSpan = s[..separatorIndex];
            var prefixLengthSpan = s[(separatorIndex + 1)..];

            if (IPAddress.TryParse(ipAddressSpan, out var ipAddress)
                && int.TryParse(prefixLengthSpan, out var prefixLength)
                && prefixLength >= 0 && prefixLength <= GetMaxPrefixLengthForAddress(ipAddress))
            {
                result = new(ipAddress, prefixLength);
                return true;
            }
        }

        result = default;
        return false;
    }

    private static int GetMaxPrefixLengthForAddress(IPAddress ipAddress) =>
        ipAddress.AddressFamily == AddressFamily.InterNetwork
            ? 32
            : 128;
}
#endif
