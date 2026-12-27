using System.Globalization;
using Microsoft.Extensions.Options;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Helpers;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

public class VerificationGuard : IVerificationGuard {
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);

    private readonly ITwoFactorChallengeStore _challenges;
    private readonly TotpOptions _totp;
    private readonly int _maxPerDay;

    public VerificationGuard(ITwoFactorChallengeStore challenges, IOptions<Omni2FaOptions> options) {
        _challenges = challenges;
        _totp = options.Value.Totp;
        _maxPerDay = options.Value.RateLimit.MaxWrongCodesPerDay;
    }

    public async Task<bool> TryReserveAttemptAsync(TwoFactorMethod method, CancellationToken cancellationToken = default) {
        if (method.Type == TwoFactorMethodType.Totp) {
            var isWithinWindow = await TryCountAsync(method, _totp.AttemptWindow, _totp.MaxVerifyAttempts, cancellationToken).ConfigureAwait(false);
            if (!isWithinWindow) {
                return false;
            }
        }
        return await TryCountAsync(method, Day, _maxPerDay, cancellationToken).ConfigureAwait(false);
    }

    public async Task ResetAsync(TwoFactorMethod method, CancellationToken cancellationToken = default) {
        if (method.Type == TwoFactorMethodType.Totp) {
            await _challenges.ResetAttemptsAsync(CounterId(method, _totp.AttemptWindow), cancellationToken).ConfigureAwait(false);
        }
        await _challenges.ResetAttemptsAsync(CounterId(method, Day), cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> TryUseTotpStepAsync(TwoFactorMethod method, long timeStep, CancellationToken cancellationToken = default) {
        var now = DateTime.UtcNow;
        var acceptedSteps = 2 * _totp.ToleranceSteps + 1;
        var row = new TwoFactorChallenge {
            Id = ChallengeKeyHelpers.Derive("totp-step", method.Id.ToString(), timeStep.ToString(CultureInfo.InvariantCulture)),
            UserId = method.UserId,
            Kind = TwoFactorChallengeKind.UsedCode,
            MethodId = method.Id,
            CreatedAt = now,
            // Outlives the code by one step.
            ExpiresAt = now.AddSeconds((acceptedSteps + 1) * _totp.PeriodSeconds),
        };
        return await _challenges.TryAddAsync(row, cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> TryCountAsync(TwoFactorMethod method, TimeSpan window, int limit, CancellationToken cancellationToken) {
        var id = CounterId(method, window);
        if (await _challenges.TryReserveAttemptAsync(id, limit, cancellationToken).ConfigureAwait(false)) {
            return true;
        }

        var now = DateTime.UtcNow;
        var counter = new TwoFactorChallenge {
            Id = id,
            UserId = method.UserId,
            Kind = TwoFactorChallengeKind.AttemptCounter,
            MethodId = method.Id,
            CreatedAt = now,
            // Outlives its window.
            ExpiresAt = now.Add(window).Add(window),
        };
        await _challenges.TryAddAsync(counter, cancellationToken).ConfigureAwait(false);
        return await _challenges.TryReserveAttemptAsync(id, limit, cancellationToken).ConfigureAwait(false);
    }

    private static Guid CounterId(TwoFactorMethod method, TimeSpan window) {
        var windowNumber = DateTime.UtcNow.Ticks / window.Ticks;
        return ChallengeKeyHelpers.Derive(
            "attempts",
            method.Id.ToString(),
            window.Ticks.ToString(CultureInfo.InvariantCulture),
            windowNumber.ToString(CultureInfo.InvariantCulture));
    }
}
