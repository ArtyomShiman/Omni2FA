using System.Net;
using Omni2FA.AspNetCore.Internal;
using Xunit;

namespace Omni2FA.Tests;

public class ClientAddressKeyTests {
    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    [InlineData("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2:bbbb::9", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:3::1", "2001:db8:1:3::/64")]
    public void Addresses_one_client_controls_share_a_key(string address, string expected) {
        Assert.Equal(expected, ClientAddressKey.For(IPAddress.Parse(address)));
    }
}
