using Microsoft.Extensions.DependencyInjection;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public class GraceWindowTests {
    [Fact]
    public async Task Only_a_confirmation_opens_the_window() {
        using var host = new TestHost(o => o.StepUp.GraceWindow = TimeSpan.FromMinutes(1));
        var (methodId, secret) = await host.AddTotp("u");
        var login = new ChallengeVerifyRequest { MethodId = methodId, Code = TestHost.TotpCode(secret) };
        var confirmation = new ChallengeVerifyRequest { MethodId = methodId, Code = TestHost.TotpCode(secret, 1) };

        var loggedIn = await host.InScope(sp => sp.GetRequiredService<ITwoFactorChallengeService>().VerifyAsync("u", login));
        var confirmed = await host.InScope(sp => sp.GetRequiredService<ITwoFactorChallengeService>().VerifyStepUpAsync("u", confirmation));

        Assert.True(loggedIn.IsSuccess);
        Assert.NotNull(confirmed.Value!.GraceUntil);
        Assert.False(await RedeemStepUp(loggedIn.Value!.VerifiedToken));
        Assert.True(await RedeemStepUp(confirmed.Value.StepUpToken));
        Assert.True(await RedeemStepUp(confirmed.Value.StepUpToken));

        Task<bool> RedeemStepUp(string token) {
            return host.InScope(sp => sp.GetRequiredService<ITwoFactorTokenService>().RedeemStepUpAsync("u", token));
        }
    }
}
