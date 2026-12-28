using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Errors;
using Omni2FA.Core.Services;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public sealed class CodeReuseTests : IDisposable {
    private readonly TestHost _host = new();

    public void Dispose() => _host.Dispose();

    [Fact]
    public async Task Totp_code_works_once() {
        var (methodId, secret) = await _host.AddTotp("u");
        var code = TestHost.TotpCode(secret);

        Assert.True(await _host.Login("u", methodId, code));
        Assert.False(await _host.Login("u", methodId, code));
        Assert.True(await _host.Login("u", methodId, TestHost.TotpCode(secret, 1)));
    }

    [Fact]
    public async Task Totp_code_works_once_in_parallel() {
        var (methodId, secret) = await _host.AddTotp("u");
        var code = TestHost.TotpCode(secret);

        // 5 = attempt limit.
        var results = await _host.InParallel(5, _ => _host.Login("u", methodId, code));

        Assert.Single(results, accepted => accepted);
    }

    [Fact]
    public async Task Totp_code_from_enrollment_does_not_log_in() {
        var start = await _host.InScope(sp => sp.GetRequiredService<ITotpEnrollmentService>().StartAsync("u", "u"));
        var code = TestHost.TotpCode(start.Value!.Secret);
        var request = new TotpEnrollConfirmRequest { EnrollmentId = start.Value.EnrollmentId, Code = code };
        var confirmed = await _host.InScope(sp => sp.GetRequiredService<ITotpEnrollmentService>().ConfirmAsync("u", request));

        Assert.True(confirmed.IsSuccess);
        Assert.False(await _host.Login("u", confirmed.Value!.MethodId, code));
        Assert.True(await _host.Login("u", confirmed.Value.MethodId, TestHost.TotpCode(start.Value.Secret, 1)));
    }

    [Fact]
    public async Task Emailed_code_works_once_in_parallel() {
        var methodId = await _host.AddEmail("u");
        var code = await _host.SendLoginCode("u", methodId);

        var results = await _host.InParallel(5, _ => _host.Login("u", methodId, code));

        Assert.Single(results, accepted => accepted);
    }

    [Fact]
    public async Task Emailed_code_is_not_readable_from_the_database() {
        var methodId = await _host.AddEmail("u");
        var code = await _host.SendLoginCode("u", methodId);

        var stored = await _host.InScope(sp => sp.GetRequiredService<TestDbContext>().Set<TwoFactorChallenge>().Select(c => c.EmailOtpHash).SingleAsync());

        Assert.NotEqual(Core.Helpers.OtpHelpers.HashOtp(code), stored);
        Assert.InRange(stored!.Length, 1, 256);
        Assert.True(await _host.Login("u", methodId, code));
    }

    [Fact]
    public async Task Recovery_code_works_once_in_parallel() {
        var codes = await _host.InScope(sp => sp.GetRequiredService<IRecoveryCodeService>().GenerateIfNoneAsync("u"));

        var results = await _host.InParallel(8, _ => Recover(codes![0]));

        Assert.Single(results, error => error is null);
        Assert.Equal(7, results.Count(error => error == Omni2FaErrorCodes.RecoveryCodeUsed));
        Assert.Null(await Recover(codes![9].ToLowerInvariant().Replace("-", "", StringComparison.Ordinal)));
        Assert.Equal(Omni2FaErrorCodes.RecoveryCodeInvalid, await Recover("0000-0000-00"));
    }

    [Fact]
    public async Task Recovery_code_issued_before_0_11_still_works_once() {
        var bytes = System.Security.Cryptography.SHA256.HashData("ABCD123456"u8.ToArray());
        await _host.InScope(async sp => {
            var db = sp.GetRequiredService<TestDbContext>();
            db.Add(new RecoveryCode { Id = Guid.NewGuid(), UserId = "u", CodeHash = Convert.ToHexString(bytes).ToLowerInvariant(), CreatedAt = DateTime.UtcNow });
            return await db.SaveChangesAsync();
        });

        Assert.Null(await Recover("abcd-1234-56"));
        Assert.Equal(Omni2FaErrorCodes.RecoveryCodeUsed, await Recover("abcd-1234-56"));
    }

    [Fact]
    public async Task Stored_recovery_hash_fits_the_existing_column() {
        await _host.InScope(sp => sp.GetRequiredService<IRecoveryCodeService>().GenerateIfNoneAsync("u"));
        var hashes = await _host.InScope(sp => sp.GetRequiredService<TestDbContext>().Set<RecoveryCode>().Select(c => c.CodeHash).ToListAsync());

        Assert.Equal(10, hashes.Distinct().Count());
        Assert.All(hashes, hash => Assert.InRange(hash.Length, 1, 128));
    }

    [Fact]
    public async Task Verified_token_opens_one_session() {
        var token = Issue(tokens => tokens.IssueVerified("u"));

        var results = await _host.InParallel(8, _ => Redeem(token));

        Assert.Single(results, subject => subject == "u");
        Assert.Equal(7, results.Count(subject => subject is null));
    }

    [Fact]
    public async Task Only_a_verified_token_can_be_redeemed() {
        Assert.Null(await Redeem(Issue(tokens => tokens.IssuePreAuth("u"))));
        Assert.Null(await Redeem(Issue(tokens => tokens.IssueStepUp("u"))));
        Assert.Null(await Redeem("garbage"));
        Assert.Null(await Redeem(null));
    }

    [Fact]
    public async Task Step_up_token_of_another_user_is_rejected_and_not_spent() {
        var token = Issue(tokens => tokens.IssueStepUp("u"));

        Assert.False(await RedeemStepUp("other", token));
        Assert.True(await RedeemStepUp("u", token));
        Assert.False(await RedeemStepUp("u", token));
    }

    private Task<bool> RedeemStepUp(string userId, string token) {
        return _host.InScope(sp => sp.GetRequiredService<ITwoFactorTokenService>().RedeemStepUpAsync(userId, token));
    }

    private string Issue(Func<ITwoFactorTokenService, PreAuthTokenInfo> issue) {
        using var scope = _host.Services.CreateScope();
        return issue(scope.ServiceProvider.GetRequiredService<ITwoFactorTokenService>()).Token;
    }

    private Task<string?> Redeem(string? token) {
        return _host.InScope(sp => sp.GetRequiredService<ITwoFactorTokenService>().RedeemVerifiedAsync(token));
    }

    private Task<string?> Recover(string code) {
        return _host.InScope(async sp => {
            var result = await sp.GetRequiredService<IRecoveryCodeService>().VerifyAsync("u", new RecoveryCodeVerifyRequest { RecoveryCode = code });
            return result.ErrorCode;
        });
    }
}
