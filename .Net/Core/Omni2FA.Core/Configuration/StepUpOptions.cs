namespace Omni2FA.Core.Configuration;

/// <summary>Step-up settings. Tokens are signed with <see cref="PreAuthOptions.SigningKey"/>.</summary>
public class StepUpOptions {
    /// <summary>Step-up token lifetime.</summary>
    public TimeSpan Ttl { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Time a step-up confirmation satisfies further protected calls. Zero = every call confirms. Max <see cref="Ttl"/>.</summary>
    public TimeSpan GraceWindow { get; set; } = TimeSpan.Zero;

    /// <summary>Request header carrying the token.</summary>
    public string HeaderName { get; set; } = "X-Omni2FA-StepUp";

    /// <summary>Gates <c>/enroll/*/start</c>. Skipped when the user has no method.</summary>
    public bool RequireTwoFactorToEnroll { get; set; } = true;

    /// <summary>Gates <c>DELETE /methods/{id}</c>.</summary>
    public bool RequireTwoFactorToRemoveMethod { get; set; } = true;

    /// <summary>Gates <c>/recovery-codes/regenerate</c>.</summary>
    public bool RequireTwoFactorToRegenerateRecoveryCodes { get; set; } = true;
}
