namespace Omni2FA.Core.Stores;

/// <summary>Spent ids of step-up and verified tokens. Must be shared by all host instances.</summary>
public interface IStepUpNonceStore {
    /// <summary>Atomic. False if already consumed or expired.</summary>
    Task<bool> TryConsumeAsync(string jti, DateTime expiresAtUtc, CancellationToken cancellationToken = default);
}
