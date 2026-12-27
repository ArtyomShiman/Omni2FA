using Omni2FA.Core.Entities;

namespace Omni2FA.Core.Services.Interfaces;

public interface IVerificationGuard {
    /// <summary>Atomic; call before checking the code. False if the limit is reached.</summary>
    Task<bool> TryReserveAttemptAsync(TwoFactorMethod method, CancellationToken cancellationToken = default);

    Task ResetAsync(TwoFactorMethod method, CancellationToken cancellationToken = default);

    /// <summary>Atomic. False if the step was already used.</summary>
    Task<bool> TryUseTotpStepAsync(TwoFactorMethod method, long timeStep, CancellationToken cancellationToken = default);
}
