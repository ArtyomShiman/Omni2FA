using Omni2FA.Core.Enums;

namespace Omni2FA.Core.Entities;

/// <summary>Short-lived state: ceremony, spent code, or attempt counter. Purged after <see cref="ExpiresAt"/>.</summary>
public class TwoFactorChallenge {
    public Guid Id { get; set; }

    public string UserId { get; set; } = string.Empty;

    public TwoFactorChallengeKind Kind { get; set; }

    /// <summary>Null for enrollment.</summary>
    public Guid? MethodId { get; set; }

    /// <summary>Encrypted candidate secret.</summary>
    public string? TotpSecretCandidate { get; set; }

    /// <summary>Encrypted SHA-256 of the code.</summary>
    public string? EmailOtpHash { get; set; }

    /// <summary>Set for enrollment only.</summary>
    public string? EmailAddress { get; set; }

    public byte[]? WebAuthnChallenge { get; set; }

    /// <summary>UTC.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>UTC.</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>UTC. Null = still active.</summary>
    public DateTime? ConsumedAt { get; set; }

    public int FailedAttempts { get; set; }
}
