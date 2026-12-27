namespace Omni2FA.Core.Services.Interfaces;

/// <summary>Pre-auth, verified-handoff and step-up tokens. Purposes are not interchangeable.</summary>
public interface IPreAuthTokenIssuer {
    PreAuthTokenInfo Issue(string userId);

    /// <summary>User id, or null if invalid.</summary>
    string? ValidateAndGetUserId(string token);

    PreAuthTokenInfo IssueVerified(string userId);

    /// <summary>Does not spend the token; finalize must use <see cref="IVerifiedTokenRedeemer"/>.</summary>
    VerifiedTokenClaims? ReadVerified(string token);

    PreAuthTokenInfo IssueStepUp(string userId);

    /// <summary>Claims, or null if invalid. Does not spend the token.</summary>
    StepUpTokenClaims? ValidateStepUp(string token);
}
