namespace Omni2FA.Core.Services.Interfaces;

public interface IVerifiedTokenRedeemer {
    /// <summary>Spends the token. User id, or null if invalid or already spent.</summary>
    Task<string?> RedeemAsync(string? token, CancellationToken cancellationToken = default);
}
