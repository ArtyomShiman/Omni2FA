using Microsoft.Extensions.Options;
using Omni2FA.Core.Audit;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Errors;
using Omni2FA.Core.Helpers;
using Omni2FA.Core.Results;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

public class RecoveryCodeService : IRecoveryCodeService {
    private readonly IRecoveryCodeStore _store;
    private readonly IOmni2FaAuditSink _audit;
    private readonly ITwoFactorTokenService _tokens;
    private readonly int _count;

    public RecoveryCodeService(IRecoveryCodeStore store, IOmni2FaAuditSink audit, ITwoFactorTokenService tokens, IOptions<Omni2FaOptions> options) {
        _store = store;
        _audit = audit;
        _tokens = tokens;
        _count = options.Value.RecoveryCodes.Count;
    }

    public async Task<IReadOnlyList<string>?> GenerateIfNoneAsync(string userId, CancellationToken cancellationToken = default) {
        if (await _store.HasAnyAsync(userId, cancellationToken).ConfigureAwait(false)) {
            return null;
        }
        var codes = await GenerateAndSaveAsync(userId, cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(new Omni2FaAuditEvent { Type = Omni2FaAuditEventType.RecoveryCodesGenerated, UserId = userId }, cancellationToken).ConfigureAwait(false);
        return codes;
    }

    public async Task<Result<RecoveryCodesResponse>> RegenerateAsync(string userId, CancellationToken cancellationToken = default) {
        await _store.DeleteByUserAsync(userId, cancellationToken).ConfigureAwait(false);
        var codes = await GenerateAndSaveAsync(userId, cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(new Omni2FaAuditEvent { Type = Omni2FaAuditEventType.RecoveryCodesRegenerated, UserId = userId }, cancellationToken).ConfigureAwait(false);
        return Result<RecoveryCodesResponse>.Success(new RecoveryCodesResponse { RecoveryCodes = codes });
    }

    public async Task<Result<VerifySuccessResponse>> VerifyAsync(string userId, RecoveryCodeVerifyRequest request, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(request.RecoveryCode)) {
            return Result<VerifySuccessResponse>.Failure(Omni2FaErrorCodes.RecoveryCodeInvalid);
        }
        var all = await _store.ListByUserAsync(userId, cancellationToken).ConfigureAwait(false);
        var hashes = all.Select(c => c.CodeHash).ToList();
        var index = RecoveryCodeHelpers.FindMatch(request.RecoveryCode, hashes);
        if (index < 0) {
            return Result<VerifySuccessResponse>.Failure(Omni2FaErrorCodes.RecoveryCodeInvalid);
        }

        var isFirstUse = await _store.TryMarkUsedAsync(all[index].Id, cancellationToken).ConfigureAwait(false);
        if (!isFirstUse) {
            return Result<VerifySuccessResponse>.Failure(Omni2FaErrorCodes.RecoveryCodeUsed);
        }
        await _audit.RecordAsync(new Omni2FaAuditEvent { Type = Omni2FaAuditEventType.RecoveryCodeUsed, UserId = userId }, cancellationToken).ConfigureAwait(false);

        var handoff = _tokens.IssueVerified(userId);
        return Result<VerifySuccessResponse>.Success(new VerifySuccessResponse {
            UserId = userId,
            VerifiedToken = handoff.Token,
            ExpiresAt = handoff.ExpiresAt,
        });
    }

    public Task WipeAsync(string userId, CancellationToken cancellationToken = default) {
        return _store.DeleteByUserAsync(userId, cancellationToken);
    }

    private async Task<IReadOnlyList<string>> GenerateAndSaveAsync(string userId, CancellationToken cancellationToken) {
        var now = DateTime.UtcNow;
        var salt = RecoveryCodeHelpers.GenerateSalt();
        var plaintext = new List<string>(_count);
        var entities = new List<RecoveryCode>(_count);
        for (var i = 0; i < _count; i++) {
            var code = RecoveryCodeHelpers.GenerateCode();
            plaintext.Add(code);
            entities.Add(new RecoveryCode {
                Id = Guid.NewGuid(),
                UserId = userId,
                CodeHash = RecoveryCodeHelpers.Hash(code, salt),
                CreatedAt = now,
            });
        }
        await _store.AddRangeAsync(entities, cancellationToken).ConfigureAwait(false);
        await _store.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return plaintext;
    }
}
