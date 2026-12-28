using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

/// <summary>HS256 JWTs. Spent token ids go to <see cref="IStepUpNonceStore"/>.</summary>
public class TwoFactorTokenService : ITwoFactorTokenService {
    public const string PurposeClaim = "omni2fa_purpose";

    public const string PurposeValue = "2fa-pending";

    public const string PurposeVerifiedValue = "2fa-verified";

    public const string PurposeStepUpValue = "2fa-stepup";

    /// <summary>Grace window end, NumericDate. Absent = single-use.</summary>
    public const string GraceUntilClaim = "omni2fa_grace_until";

    private readonly IStepUpNonceStore _nonces;
    private readonly PreAuthOptions _options;
    private readonly TimeSpan _stepUpTtl;
    private readonly TimeSpan _stepUpGraceWindow;
    private readonly SigningCredentials _signingCredentials;
    private readonly TokenValidationParameters _validationParameters;
    private readonly JwtSecurityTokenHandler _handler = new() {
        // Keep sub unmapped.
        MapInboundClaims = false,
    };

    public TwoFactorTokenService(IStepUpNonceStore nonces, IOptions<Omni2FaOptions> options) {
        _nonces = nonces;
        _options = options.Value.PreAuth;
        _stepUpTtl = options.Value.StepUp.Ttl;
        _stepUpGraceWindow = options.Value.StepUp.GraceWindow;
        var keyBytes = Encoding.UTF8.GetBytes(_options.SigningKey);
        var signingKey = new SymmetricSecurityKey(keyBytes);
        _signingCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256);
        _validationParameters = new TokenValidationParameters {
            ValidateIssuer = true,
            ValidIssuer = _options.Issuer,
            ValidateAudience = true,
            ValidAudience = _options.Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            IssuerSigningKey = signingKey,
            ClockSkew = TimeSpan.Zero,
        };
    }

    public PreAuthTokenInfo IssuePreAuth(string userId) => CreateSignedToken(userId, PurposeValue, _options.Ttl);

    public PreAuthTokenInfo IssueVerified(string userId) => CreateSignedToken(userId, PurposeVerifiedValue, _options.VerifiedTtl);

    public PreAuthTokenInfo IssueStepUp(string userId) {
        if (_stepUpGraceWindow <= TimeSpan.Zero) {
            return CreateSignedToken(userId, PurposeStepUpValue, _stepUpTtl);
        }
        // In the token, not per user: other sessions must not inherit it.
        var graceUntil = DateTimeOffset.UtcNow.Add(_stepUpGraceWindow).ToUnixTimeSeconds();
        var graceClaim = new Claim(GraceUntilClaim, graceUntil.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64);
        return CreateSignedToken(userId, PurposeStepUpValue, _stepUpTtl, graceClaim);
    }

    public string? ValidatePreAuth(string? token) {
        var principal = Validate(token, PurposeValue, out _);
        return principal is null ? null : ReadClaim(principal, JwtRegisteredClaimNames.Sub);
    }

    public async Task<string?> RedeemVerifiedAsync(string? token, CancellationToken cancellationToken = default) {
        var principal = Validate(token, PurposeVerifiedValue, out var expiresAt);
        if (principal is null) {
            return null;
        }
        var isFirstUse = await SpendAsync(principal, expiresAt, cancellationToken).ConfigureAwait(false);
        return isFirstUse ? ReadClaim(principal, JwtRegisteredClaimNames.Sub) : null;
    }

    public async Task<bool> RedeemStepUpAsync(string userId, string? token, CancellationToken cancellationToken = default) {
        var principal = Validate(token, PurposeStepUpValue, out var expiresAt);
        // Checked before spending: never burn a token that isn't this user's.
        if (principal is null || ReadClaim(principal, JwtRegisteredClaimNames.Sub) != userId) {
            return false;
        }
        // Left unspent: the token keeps its single use for after the window closes.
        if (DateTime.UtcNow < ReadGraceUntil(principal)) {
            return true;
        }
        return await SpendAsync(principal, expiresAt, cancellationToken).ConfigureAwait(false);
    }

    private Task<bool> SpendAsync(ClaimsPrincipal principal, DateTime expiresAt, CancellationToken cancellationToken) {
        return _nonces.TryConsumeAsync(ReadClaim(principal, JwtRegisteredClaimNames.Jti), expiresAt, cancellationToken);
    }

    private static string ReadClaim(ClaimsPrincipal principal, string type) {
        return principal.FindFirst(type)?.Value ?? string.Empty;
    }

    private static DateTime? ReadGraceUntil(ClaimsPrincipal principal) {
        var raw = principal.FindFirst(GraceUntilClaim)?.Value;
        if (!long.TryParse(raw, CultureInfo.InvariantCulture, out var epoch)) {
            return null;
        }
        return DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime;
    }

    private PreAuthTokenInfo CreateSignedToken(string userId, string purpose, TimeSpan ttl, Claim? extraClaim = null) {
        if (string.IsNullOrWhiteSpace(userId)) {
            throw new ArgumentException("userId must not be empty.", nameof(userId));
        }
        var now = DateTime.UtcNow;
        var expires = now.Add(ttl);
        var claims = new List<Claim> {
            new Claim(JwtRegisteredClaimNames.Sub, userId),
            new Claim(PurposeClaim, purpose),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
        };
        if (extraClaim is not null) {
            claims.Add(extraClaim);
        }
        var token = new JwtSecurityToken(
            issuer: _options.Issuer,
            audience: _options.Audience,
            claims: claims,
            notBefore: now,
            expires: expires,
            signingCredentials: _signingCredentials);
        var encoded = _handler.WriteToken(token);
        return new PreAuthTokenInfo(encoded, expires);
    }

    private ClaimsPrincipal? Validate(string? token, string requiredPurpose, out DateTime expiresAt) {
        expiresAt = default;
        if (string.IsNullOrWhiteSpace(token)) {
            return null;
        }
        try {
            var principal = _handler.ValidateToken(token, _validationParameters, out var validated);
            // Same key for all token kinds; only the purpose differs.
            if (principal.FindFirst(PurposeClaim)?.Value != requiredPurpose) {
                return null;
            }
            var hasSubject = !string.IsNullOrWhiteSpace(ReadClaim(principal, JwtRegisteredClaimNames.Sub));
            var hasId = !string.IsNullOrWhiteSpace(ReadClaim(principal, JwtRegisteredClaimNames.Jti));
            if (!hasSubject || !hasId) {
                return null;
            }
            expiresAt = validated.ValidTo;
            return principal;
        } catch {
            return null;
        }
    }
}
