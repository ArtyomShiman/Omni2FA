namespace Omni2FA.Core.Services;

public sealed record VerifiedTokenClaims(string UserId, string Jti, DateTime ExpiresAt);
