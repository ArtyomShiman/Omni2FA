namespace Omni2FA.Core.Dtos;

public class VerifySuccessResponse {
    /// <summary>Informational. The host must take the user from <see cref="VerifiedToken"/>.</summary>
    public required string UserId { get; init; }

    /// <summary>Single-use. Redeemed in finalize via <c>ITwoFactorTokenService.RedeemVerifiedAsync</c>.</summary>
    public required string VerifiedToken { get; init; }

    /// <summary>UTC.</summary>
    public required DateTime ExpiresAt { get; init; }
}
