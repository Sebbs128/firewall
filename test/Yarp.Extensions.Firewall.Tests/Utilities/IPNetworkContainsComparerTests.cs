using System.Net;

using Yarp.Extensions.Firewall.Utilities;

namespace Yarp.Extensions.Firewall.Tests.Utilities;

public class IPNetworkContainsComparerTests
{
    [Fact]
    public void Equals_ReturnsFalse_WhenRangesDontOverlap()
    {
        var comparer = IPNetworkContainsComparer.Default;

        var x = IPNetwork.Parse("10.0.0.0/8");
        var y = IPNetwork.Parse("192.168.0.0/16");
        var z = IPNetwork.Parse("2001:abcd::/32");

        // test with values on both sides to ensure transitivity
        Assert.False(comparer.Equals(x, y));
        Assert.False(comparer.Equals(x, z));

        Assert.False(comparer.Equals(y, x));
        Assert.False(comparer.Equals(y, z));

        Assert.False(comparer.Equals(z, x));
        Assert.False(comparer.Equals(z, y));
    }

    [Theory]
    [InlineData("10.0.0.1/32", "10.0.0.0/8")]
    [InlineData("10.255.255.255/32", "10.0.0.0/8")]
    [InlineData("10.0.0.1/32", "10.0.0.0/16")]
    [InlineData("10.0.255.255/32", "10.0.0.0/16")]
    [InlineData("10.0.0.0/16", "10.0.0.0/8")]
    [InlineData("2001:abcd::/128", "2001:abcd::/32")]
    [InlineData("2001:abcd:ffff:ffff:ffff:ffff:ffff:ffff/128", "2001:abcd::/32")]
    [InlineData("2001:abcd:0123::/48", "2001:abcd::/32")]
    public void Equals_ReturnsTrue_WhenRangesOverlap(string xString, string yString)
    {
        var comparer = IPNetworkContainsComparer.Default;

        var x = IPNetwork.Parse(xString);
        var y = IPNetwork.Parse(yString);

        // test with values on both sides to ensure transitivity
        Assert.True(comparer.Equals(x, y));
        Assert.True(comparer.Equals(y, x));
    }
}
