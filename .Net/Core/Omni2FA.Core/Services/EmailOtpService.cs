using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Helpers;
using Omni2FA.Core.Services.Interfaces;

namespace Omni2FA.Core.Services;

public class EmailOtpService : IEmailOtpService {
    private readonly IEmailDispatcher _dispatcher;
    private readonly IEmailMessageBuilder _builder;
    private readonly ISecretProtector _protector;
    private readonly EmailOptions _options;

    public EmailOtpService(
        IEmailDispatcher dispatcher,
        IEmailMessageBuilder builder,
        ISecretProtector protector,
        IOptions<Omni2FaOptions> options) {
        _dispatcher = dispatcher;
        _builder = builder;
        _protector = protector;
        _options = options.Value.Email;
    }

    public async Task IssueAsync(TwoFactorChallenge challenge, string email, CancellationToken cancellationToken = default) {
        var code = OtpHelpers.GenerateNumericOtp(_options.OtpDigits);
        var now = DateTime.UtcNow;
        // A bare hash of 6 digits is trivially reversible.
        challenge.EmailOtpHash = _protector.Protect(OtpHelpers.HashOtp(code));
        challenge.CreatedAt = now;
        challenge.ExpiresAt = now.Add(_options.Ttl);
        challenge.FailedAttempts = 0;

        var message = await _builder.BuildOtpMessageAsync(email, code, _options.Ttl, cancellationToken).ConfigureAwait(false);
        await _dispatcher.SendAsync(message, cancellationToken).ConfigureAwait(false);
    }

    public bool Verify(TwoFactorChallenge challenge, string code) {
        if (challenge.EmailOtpHash is null || challenge.ExpiresAt <= DateTime.UtcNow) {
            return false;
        }
        if (challenge.FailedAttempts >= _options.MaxVerifyAttempts) {
            return false;
        }
        var normalized = code.Trim().Replace(" ", "", StringComparison.Ordinal);
        var hash = TryUnprotect(challenge.EmailOtpHash);
        return hash is not null && OtpHelpers.Verify(normalized, hash);
    }

    private string? TryUnprotect(string protectedHash) {
        try {
            return _protector.Unprotect(protectedHash);
        } catch (CryptographicException) {
            return null;
        }
    }

    public DateTime ResendAvailableAt(TwoFactorChallenge challenge) {
        return challenge.CreatedAt.Add(_options.ResendCooldown);
    }
}
