namespace Omni2FA.Core.Services.Interfaces;

/// <summary>Pre-auth, verified-handoff and step-up tokens. Purposes are not interchangeable.</summary>
public interface ITwoFactorTokenService {
    PreAuthTokenInfo IssuePreAuth(string userId);

    /// <summary>User id, or null if invalid. Reusable until it expires.</summary>
    string? ValidatePreAuth(string? token);

    PreAuthTokenInfo IssueVerified(string userId);

    /// <summary>Spends the token. User id, or null if invalid or already spent.</summary>
    Task<string?> RedeemVerifiedAsync(string? token, CancellationToken cancellationToken = default);

    PreAuthTokenInfo IssueStepUp(string userId);

    /// <summary>Spends the token, except inside its grace window. False if invalid, already spent or issued to another user.</summary>
    Task<bool> RedeemStepUpAsync(string userId, string? token, CancellationToken cancellationToken = default);
}
