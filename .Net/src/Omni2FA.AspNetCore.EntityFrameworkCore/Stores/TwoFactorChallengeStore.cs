using Microsoft.EntityFrameworkCore;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Stores;

namespace Omni2FA.AspNetCore.EntityFrameworkCore.Stores;

public class TwoFactorChallengeStore : ITwoFactorChallengeStore {
    private readonly DbContext _context;

    public TwoFactorChallengeStore(DbContext context) {
        _context = context;
    }

    private DbSet<TwoFactorChallenge> Set => _context.Set<TwoFactorChallenge>();

    public Task AddAsync(TwoFactorChallenge challenge, CancellationToken cancellationToken = default) {
        if (challenge.CreatedAt == default) {
            challenge.CreatedAt = DateTime.UtcNow;
        }
        Set.Add(challenge);
        return Task.CompletedTask;
    }

    public Task<TwoFactorChallenge?> GetByIdAsync(Guid challengeId, CancellationToken cancellationToken = default) {
        return Set.FirstOrDefaultAsync(c => c.Id == challengeId, cancellationToken);
    }

    public Task<TwoFactorChallenge?> GetActiveAsync(Guid challengeId, string userId, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        return Set.FirstOrDefaultAsync(c => c.Id == challengeId && c.UserId == userId && c.ConsumedAt == null && c.ExpiresAt > now, cancellationToken);
    }

    public Task<TwoFactorChallenge?> GetActiveLoginChallengeAsync(string userId, Guid methodId, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        return Set
            .Where(c => c.UserId == userId && c.MethodId == methodId && c.Kind == TwoFactorChallengeKind.Login && c.ConsumedAt == null && c.ExpiresAt > now)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);
    }

    public Task<TwoFactorChallenge?> GetLatestActiveAsync(string userId, TwoFactorChallengeKind kind, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        return Set
            .Where(c => c.UserId == userId && c.Kind == kind && c.ConsumedAt == null && c.ExpiresAt > now)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);
    }

    public async Task<bool> TryAddAsync(TwoFactorChallenge challenge, CancellationToken cancellationToken = default) {
        // A failed INSERT aborts an open PostgreSQL transaction.
        if (await ExistsAsync(challenge.Id, cancellationToken).ConfigureAwait(false)) {
            return false;
        }
        var entry = Set.Add(challenge);
        try {
            await _context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return true;
        } catch (DbUpdateException) {
            entry.State = EntityState.Detached;
            if (await ExistsAsync(challenge.Id, cancellationToken).ConfigureAwait(false)) {
                return false;
            }
            throw;
        }
    }

    public async Task<bool> TryConsumeAsync(Guid challengeId, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        var updated = await Set
            .Where(c => c.Id == challengeId && c.ConsumedAt == null && c.ExpiresAt > now)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ConsumedAt, now), cancellationToken)
            .ConfigureAwait(false);
        return updated == 1;
    }

    public async Task<bool> TryReserveAttemptAsync(Guid challengeId, int limit, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        var updated = await Set
            .Where(c => c.Id == challengeId && c.ConsumedAt == null && c.ExpiresAt > now && c.FailedAttempts < limit)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.FailedAttempts, c => c.FailedAttempts + 1), cancellationToken)
            .ConfigureAwait(false);
        return updated == 1;
    }

    public Task ResetAttemptsAsync(Guid challengeId, CancellationToken cancellationToken = default) {
        return Set
            .Where(c => c.Id == challengeId)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.FailedAttempts, 0), cancellationToken);
    }

    public Task RemoveAllAsync(string userId, TwoFactorChallengeKind kind, CancellationToken cancellationToken = default) {
        return Set
            .Where(c => c.UserId == userId && c.Kind == kind)
            .ExecuteDeleteAsync(cancellationToken);
    }

    public Task<int> PurgeExpiredAsync(DateTime cutoffUtc, CancellationToken cancellationToken = default) {
        return Set
            .Where(c => c.ExpiresAt < cutoffUtc)
            .ExecuteDeleteAsync(cancellationToken);
    }

    public Task SaveChangesAsync(CancellationToken cancellationToken = default) {
        return _context.SaveChangesAsync(cancellationToken);
    }

    private Task<bool> ExistsAsync(Guid challengeId, CancellationToken cancellationToken) {
        return Set.AsNoTracking().AnyAsync(c => c.Id == challengeId, cancellationToken);
    }
}
