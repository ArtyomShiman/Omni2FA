using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;

namespace Omni2FA.Core.Stores;

public static class ChallengeStoreExtensions {
    /// <summary>Null if inactive or of another <paramref name="kind"/>.</summary>
    public static async Task<TwoFactorChallenge?> GetActiveEnrollmentAsync(
        this ITwoFactorChallengeStore challenges, Guid enrollmentId, string userId,
        TwoFactorChallengeKind kind, CancellationToken cancellationToken = default) {
        var challenge = await challenges.GetActiveAsync(enrollmentId, userId, cancellationToken).ConfigureAwait(false);
        return challenge is not null && challenge.Kind == kind ? challenge : null;
    }

    public static async Task AddAndSaveAsync(
        this ITwoFactorChallengeStore challenges, TwoFactorChallenge challenge, CancellationToken cancellationToken = default) {
        await challenges.AddAsync(challenge, cancellationToken).ConfigureAwait(false);
        await challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}
