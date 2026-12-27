using Omni2FA.Core.Entities;

namespace Omni2FA.Core.Stores;

public interface IRecoveryCodeStore {
    /// <summary>Used and unused.</summary>
    Task<IReadOnlyList<RecoveryCode>> ListByUserAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>Used or unused.</summary>
    Task<bool> HasAnyAsync(string userId, CancellationToken cancellationToken = default);

    Task AddRangeAsync(IEnumerable<RecoveryCode> codes, CancellationToken cancellationToken = default);

    /// <summary>Atomic conditional update: one winner among concurrent calls.</summary>
    Task<bool> TryMarkUsedAsync(Guid codeId, CancellationToken cancellationToken = default);

    Task<int> DeleteByUserAsync(string userId, CancellationToken cancellationToken = default);

    Task SaveChangesAsync(CancellationToken cancellationToken = default);
}
