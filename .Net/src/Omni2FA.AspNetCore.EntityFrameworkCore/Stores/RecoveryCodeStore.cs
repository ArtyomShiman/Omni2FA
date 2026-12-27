using Microsoft.EntityFrameworkCore;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Stores;

namespace Omni2FA.AspNetCore.EntityFrameworkCore.Stores;

public class RecoveryCodeStore : IRecoveryCodeStore {
    private readonly DbContext _context;

    public RecoveryCodeStore(DbContext context) {
        _context = context;
    }

    private DbSet<RecoveryCode> Set => _context.Set<RecoveryCode>();

    public async Task<IReadOnlyList<RecoveryCode>> ListByUserAsync(string userId, CancellationToken cancellationToken = default) {
        return await Set.Where(c => c.UserId == userId).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task<bool> HasAnyAsync(string userId, CancellationToken cancellationToken = default) {
        return Set.AsNoTracking().AnyAsync(c => c.UserId == userId, cancellationToken);
    }

    public Task AddRangeAsync(IEnumerable<RecoveryCode> codes, CancellationToken cancellationToken = default) {
        Set.AddRange(codes);
        return Task.CompletedTask;
    }

    public async Task<bool> TryMarkUsedAsync(Guid codeId, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        var updated = await Set
            .Where(c => c.Id == codeId && c.UsedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedAt, now), cancellationToken)
            .ConfigureAwait(false);
        return updated == 1;
    }

    public Task<int> DeleteByUserAsync(string userId, CancellationToken cancellationToken = default) {
        return Set.Where(c => c.UserId == userId).ExecuteDeleteAsync(cancellationToken);
    }

    public Task SaveChangesAsync(CancellationToken cancellationToken = default) {
        return _context.SaveChangesAsync(cancellationToken);
    }
}
