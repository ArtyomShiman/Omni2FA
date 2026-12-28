using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Omni2FA.Core.Audit;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Helpers;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.AspNetCore.Services;

/// <summary>A random secret in an HttpOnly cookie; the challenge table keeps only an id derived from it.</summary>
public class RememberedBrowserService : IRememberedBrowserService {
    private const int SecretBytes = 32;

    private readonly IHttpContextAccessor _http;
    private readonly ITwoFactorChallengeStore _challenges;
    private readonly IOmni2FaAuditSink _audit;
    private readonly RememberBrowserOptions _options;

    public RememberedBrowserService(IHttpContextAccessor http, ITwoFactorChallengeStore challenges, IOmni2FaAuditSink audit, IOptions<Omni2FaOptions> options) {
        _http = http;
        _challenges = challenges;
        _audit = audit;
        _options = options.Value.RememberBrowser;
    }

    private bool IsEnabled => _options.Lifetime > TimeSpan.Zero;

    public async Task RememberAsync(string userId, CancellationToken cancellationToken = default) {
        var response = _http.HttpContext?.Response;
        if (!IsEnabled || response is null) {
            return;
        }
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(SecretBytes));
        var now = DateTime.UtcNow;
        var browser = new TwoFactorChallenge {
            Id = BuildId(userId, secret),
            UserId = userId,
            Kind = TwoFactorChallengeKind.RememberedBrowser,
            CreatedAt = now,
            ExpiresAt = now.Add(_options.Lifetime),
        };
        await _challenges.TryAddAsync(browser, cancellationToken).ConfigureAwait(false);

        response.Cookies.Append(BuildCookieName(userId), secret, new CookieOptions {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/",
            MaxAge = _options.Lifetime,
            IsEssential = true,
        });
        await _audit.RecordAsync(new Omni2FaAuditEvent { Type = Omni2FaAuditEventType.BrowserRemembered, UserId = userId }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> IsRememberedAsync(string userId, CancellationToken cancellationToken = default) {
        var secret = _http.HttpContext?.Request.Cookies[BuildCookieName(userId)];
        if (!IsEnabled || string.IsNullOrEmpty(secret)) {
            return false;
        }
        var browser = await _challenges.GetActiveAsync(BuildId(userId, secret), userId, cancellationToken).ConfigureAwait(false);
        return browser?.Kind == TwoFactorChallengeKind.RememberedBrowser;
    }

    public Task ForgetAllAsync(string userId, CancellationToken cancellationToken = default) {
        return _challenges.RemoveAllAsync(userId, TwoFactorChallengeKind.RememberedBrowser, cancellationToken);
    }

    private static Guid BuildId(string userId, string secret) => ChallengeKeyHelpers.Derive("browser", userId, secret);

    // Per user, so people sharing a browser do not overwrite each other.
    private string BuildCookieName(string userId) => $"{_options.CookieName}_{ChallengeKeyHelpers.Derive("browser-cookie", userId):N}";
}
