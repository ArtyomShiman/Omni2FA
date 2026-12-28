using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;

namespace Omni2FA.Core.Stores;

public interface ITwoFactorChallengeStore {
    Task AddAsync(TwoFactorChallenge challenge, CancellationToken cancellationToken = default);

    Task<TwoFactorChallenge?> GetByIdAsync(Guid challengeId, CancellationToken cancellationToken = default);

    /// <summary>Unconsumed and unexpired.</summary>
    Task<TwoFactorChallenge?> GetActiveAsync(Guid challengeId, string userId, CancellationToken cancellationToken = default);

    /// <summary>Unconsumed and unexpired login challenge of the method.</summary>
    Task<TwoFactorChallenge?> GetActiveLoginChallengeAsync(string userId, Guid methodId, CancellationToken cancellationToken = default);

    /// <summary>Newest unconsumed and unexpired.</summary>
    Task<TwoFactorChallenge?> GetLatestActiveAsync(string userId, TwoFactorChallengeKind kind, CancellationToken cancellationToken = default);

    /// <summary>Atomic insert by caller-computed id, saved immediately. False if the id exists.</summary>
    Task<bool> TryAddAsync(TwoFactorChallenge challenge, CancellationToken cancellationToken = default);

    /// <summary>Atomic conditional update: one winner among concurrent calls. False if consumed or expired.</summary>
    Task<bool> TryConsumeAsync(Guid challengeId, CancellationToken cancellationToken = default);

    /// <summary>Atomic increment while below <paramref name="limit"/>. False if exhausted, inactive or missing.</summary>
    Task<bool> TryReserveAttemptAsync(Guid challengeId, int limit, CancellationToken cancellationToken = default);

    Task ResetAttemptsAsync(Guid challengeId, CancellationToken cancellationToken = default);

    /// <summary>Deletes the user's rows of one kind immediately.</summary>
    Task RemoveAllAsync(string userId, TwoFactorChallengeKind kind, CancellationToken cancellationToken = default);

    /// <summary>Returns the number of deleted rows.</summary>
    Task<int> PurgeExpiredAsync(DateTime cutoffUtc, CancellationToken cancellationToken = default);

    Task SaveChangesAsync(CancellationToken cancellationToken = default);
}
