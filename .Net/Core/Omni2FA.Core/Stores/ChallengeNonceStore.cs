using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Helpers;

namespace Omni2FA.Core.Stores;

public class ChallengeNonceStore : IStepUpNonceStore {
    // Oracle stores an empty string as NULL.
    private const string NoUser = "-";

    private readonly ITwoFactorChallengeStore _challenges;

    public ChallengeNonceStore(ITwoFactorChallengeStore challenges) {
        _challenges = challenges;
    }

    public async Task<bool> TryConsumeAsync(string jti, DateTime expiresAtUtc, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        if (expiresAtUtc <= now) {
            return false;
        }
        var row = new TwoFactorChallenge {
            Id = ChallengeKeyHelpers.Derive("token", jti),
            UserId = NoUser,
            Kind = TwoFactorChallengeKind.UsedCode,
            CreatedAt = now,
            ExpiresAt = expiresAtUtc,
        };
        return await _challenges.TryAddAsync(row, cancellationToken).ConfigureAwait(false);
    }
}
