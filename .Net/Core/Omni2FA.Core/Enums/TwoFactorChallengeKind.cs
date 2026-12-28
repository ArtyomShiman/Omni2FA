namespace Omni2FA.Core.Enums;

public enum TwoFactorChallengeKind {
    Login = 0,
    EnrollTotp = 1,
    EnrollEmail = 2,
    EnrollWebAuthn = 3,
    /// <summary>Spent token id or TOTP step.</summary>
    UsedCode = 4,
    /// <summary>Attempts per method per window.</summary>
    AttemptCounter = 5,
    /// <summary>Lives for the configured lifetime, not minutes.</summary>
    RememberedBrowser = 6,
}
