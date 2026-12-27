using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Omni2FA.Core.Configuration;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public class OptionsValidationTests {
    [Theory]
    [InlineData(null, "vendor:", false)]
    [InlineData("", "vendor:", false)]
    [InlineData("customer:", "customer:", false)]
    [InlineData("customer:", "customer:vip:", false)]
    [InlineData("customer:", "vendor:", true)]
    public void Audience_subjects_cannot_collide(string? first, string? second, bool isValid) {
        Action<Omni2FaOptions> configure = o => {
            o.AspNetCore.Audiences.Add(new Omni2FaAudienceOptions { Name = "a", RoutePrefix = "/a", SubjectPrefix = first });
            o.AspNetCore.Audiences.Add(new Omni2FaAudienceOptions { Name = "b", RoutePrefix = "/b", SubjectPrefix = second });
        };

        Assert.Equal(isValid, IsValid(configure));
    }

    [Fact]
    public void Attempt_limits_must_be_positive() {
        Assert.False(IsValid(o => o.RateLimit.MaxWrongCodesPerDay = 0));
        Assert.False(IsValid(o => o.Totp.MaxVerifyAttempts = 0));
        Assert.False(IsValid(o => o.Email.MaxVerifyAttempts = 0));
        Assert.False(IsValid(o => o.Totp.AttemptWindow = TimeSpan.Zero));
        Assert.True(IsValid(_ => { }));
    }

    private static bool IsValid(Action<Omni2FaOptions> configure) {
        try {
            using var host = new TestHost(configure);
            return host.Services.GetRequiredService<IOptions<Omni2FaOptions>>().Value is not null;
        } catch (OptionsValidationException) {
            return false;
        }
    }
}
