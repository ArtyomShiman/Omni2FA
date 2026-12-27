using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Services;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public class AttemptLimitTests {
    [Fact]
    public async Task Parallel_wrong_totp_codes_do_not_slip_past_the_limit() {
        using var host = new TestHost();
        var (methodId, secret) = await host.AddTotp("u");
        var wrong = TestHost.WrongCode(TestHost.TotpCode(secret));

        await host.InParallel(100, _ => host.Login("u", methodId, wrong));

        Assert.Equal(95, host.Audit.Events.Count(e => e.Detail == TwoFactorChallengeService.AttemptLimitDetail));
        Assert.False(await host.Login("u", methodId, TestHost.TotpCode(secret)));
    }

    [Fact]
    public async Task Parallel_wrong_emailed_codes_do_not_slip_past_the_limit() {
        using var host = new TestHost();
        var methodId = await host.AddEmail("u");
        var code = await host.SendLoginCode("u", methodId);

        await host.InParallel(50, _ => host.Login("u", methodId, TestHost.WrongCode(code)));

        Assert.Equal(45, host.Audit.Events.Count(e => e.Detail == TwoFactorChallengeService.AttemptLimitDetail));
        Assert.False(await host.Login("u", methodId, code));
    }

    [Fact]
    public async Task Correct_code_clears_the_count() {
        using var host = new TestHost();
        var (methodId, secret) = await host.AddTotp("u");
        var wrong = TestHost.WrongCode(TestHost.TotpCode(secret));

        for (var i = 0; i < 4; i++) {
            Assert.False(await host.Login("u", methodId, wrong));
        }
        Assert.True(await host.Login("u", methodId, TestHost.TotpCode(secret)));
        for (var i = 0; i < 4; i++) {
            Assert.False(await host.Login("u", methodId, wrong));
        }
        Assert.True(await host.Login("u", methodId, TestHost.TotpCode(secret, 1)));
    }

    [Fact]
    public async Task Daily_limit_survives_new_emailed_codes_and_spares_other_methods() {
        using var host = new TestHost(o => {
            o.RateLimit.MaxWrongCodesPerDay = 7;
            o.Email.ResendCooldown = TimeSpan.Zero;
        });
        var emailId = await host.AddEmail("u");
        var (totpId, secret) = await host.AddTotp("u");

        for (var i = 0; i < 7; i++) {
            var sent = await host.SendLoginCode("u", emailId);
            Assert.False(await host.Login("u", emailId, TestHost.WrongCode(sent)));
        }
        var last = await host.SendLoginCode("u", emailId);

        Assert.False(await host.Login("u", emailId, last));
        Assert.True(await host.Login("u", totpId, TestHost.TotpCode(secret)));
    }

    [Fact]
    public async Task Enrollment_start_does_not_send_a_second_email_within_the_cooldown() {
        using var host = new TestHost();

        var first = await StartEmail(host, "a@example.com");
        var again = await StartEmail(host, "A@example.com");
        var other = await StartEmail(host, "victim@example.com");

        Assert.Equal(first.Value!.EnrollmentId, again.Value!.EnrollmentId);
        Assert.Equal(Core.Errors.Omni2FaErrorCodes.TooManyAttempts, other.ErrorCode);
        Assert.Single(host.Email.Sent);
    }

    [Fact]
    public async Task Markers_do_not_disturb_ceremonies_and_are_purged() {
        using var host = new TestHost();
        var (methodId, secret) = await host.AddTotp("u");
        Assert.True(await host.Login("u", methodId, TestHost.TotpCode(secret)));

        await host.InScope(async sp => {
            var store = sp.GetRequiredService<ITwoFactorChallengeStore>();
            Assert.Null(await store.GetActiveLoginChallengeAsync("u", methodId));
            Assert.NotNull(await store.GetLatestActiveAsync("u", TwoFactorChallengeKind.UsedCode));
            await store.PurgeExpiredAsync(DateTime.UtcNow.AddYears(30));
            Assert.Empty(await sp.GetRequiredService<TestDbContext>().Set<TwoFactorChallenge>().ToListAsync());
            return true;
        });
    }

    private static Task<Core.Results.Result<Core.Dtos.EmailEnrollStartResponse>> StartEmail(TestHost host, string email) {
        return host.InScope(sp => sp.GetRequiredService<IEmailEnrollmentService>().StartAsync("u", email));
    }
}
