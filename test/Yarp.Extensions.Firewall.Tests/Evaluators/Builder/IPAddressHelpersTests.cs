#nullable enable
using Yarp.Extensions.Firewall.Evaluators.Builder;

namespace Yarp.Extensions.Firewall.Tests.Evaluators.Builder;

public class IPAddressHelpersTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void TryParseCidrRange_ContainsError_WhenStringIsEmpty(string? input)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, input);

        Assert.Single(context.Errors, e => e is InvalidOperationException { Message: "The value is empty" });
    }

    [Theory]
    [InlineData("1")]
    [InlineData("//")]
    public void TryParseCidrRange_ContainsError_WhenStringDoesNotHaveExactlyOneSeparator(string input)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, input);

        Assert.Single(context.Errors, e => e is InvalidOperationException opEx &&
            opEx.Message.Equals($"The value does not contain a CIDR range: {input}"));
    }

    [Theory]
    [InlineData("asdf")]
    [InlineData("314.159")]
    public void TryParseCidrRange_ContainsError_WhenIpAddressIsNotValid(string address)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, $"{address}/1");

        Assert.Single(context.Errors, e => e is InvalidOperationException opEx &&
            opEx.Message.Equals($"The value does not contain a valid IP address: {address}"));
    }

    [Theory]
    [InlineData("10.0.0.0", "48")]
    [InlineData("10.0.0.0", "-1")]
    [InlineData("10.0.0.0", "asdf")]
    [InlineData("2001::", "200")]
    public void TryParseCidrRange_ContainsError_WhenCidrMaskIsNotValid(string address, string mask)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, $"{address}/{mask}");

        Assert.Single(context.Errors, e => e is InvalidOperationException opEx &&
            opEx.Message.Equals($"The value does not contain a valid CIDR mask: {mask}"));
    }

    [Theory]
    [InlineData("asdf", "asdf")]
    [InlineData("314.159", "-1")]
    public void TryParseCidrRange_CombinesErrors_WhenMultipleSegmentsInvalid(string address, string mask)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, $"{address}/{mask}");

        Assert.Equal(2, context.Errors.Count);
        Assert.Collection(context.Errors,
            e =>
            {
                var opEx = Assert.IsType<InvalidOperationException>(e);
                Assert.Equal(opEx.Message, $"The value does not contain a valid IP address: {address}");
            },
            e =>
            {
                var opEx = Assert.IsType<InvalidOperationException>(e);
                Assert.Equal(opEx.Message, $"The value does not contain a valid CIDR mask: {mask}");
            });
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("2001:abcd::/32")]
    public void TryParseCidrRange_ContainsNoErrors_WhenIpAddressRangeIsValid(string cidrString)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseCidrRange(context, cidrString);

        Assert.Empty(context.Errors);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void TryParseIpAddress_ContainsError_WhenStringIsEmpty(string? input)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseIpAddress(context, input);

        Assert.Single(context.Errors, e => e is InvalidOperationException { Message: "The value is empty" });
    }

    [Theory]
    [InlineData("asdf")]
    [InlineData("314.159")]
    public void TryParseIpAddress_ContainsError_WhenIpAddressIsNotValid(string address)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseIpAddress(context, address);

        Assert.Single(context.Errors, e => e is InvalidOperationException opEx &&
            opEx.Message.Equals($"The value does not contain a valid IP address: {address}"));
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("2001:abcd::1234")]
    public void TryParseIpAddress_ContainsNoErrors_WhenIpAddressIsValid(string ipAddressString)
    {
        var context = new EvaluatorValidationContext();
        IPAddressHelpers.TryParseIpAddress(context, ipAddressString);

        Assert.Empty(context.Errors);
    }
}
