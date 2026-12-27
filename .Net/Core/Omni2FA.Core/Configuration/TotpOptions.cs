namespace Omni2FA.Core.Configuration;

/// <summary>TOTP parameters (RFC 6238).</summary>
public class TotpOptions {
    /// <summary>Issuer in the <c>otpauth://</c> URI.</summary>
    public string Issuer { get; set; } = "Omni2FA";

    public int SecretByteLength { get; set; } = 20;

    public int Digits { get; set; } = 6;

    public int PeriodSeconds { get; set; } = 30;

    /// <summary>Accepted clock skew, ± steps.</summary>
    public int ToleranceSteps { get; set; } = 1;

    /// <summary>Wrong codes per <see cref="AttemptWindow"/>; then every code is rejected.</summary>
    public int MaxVerifyAttempts { get; set; } = 5;

    /// <summary>Fixed window for <see cref="MaxVerifyAttempts"/>.</summary>
    public TimeSpan AttemptWindow { get; set; } = TimeSpan.FromMinutes(5);
}
