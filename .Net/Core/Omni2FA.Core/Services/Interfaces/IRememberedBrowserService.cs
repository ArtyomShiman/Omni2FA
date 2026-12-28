namespace Omni2FA.Core.Services.Interfaces;

/// <summary>Browsers the user chose to remember. Always per user: another user of the same browser still confirms.</summary>
public interface IRememberedBrowserService {
    /// <summary>Remembers the browser of the current request.</summary>
    Task RememberAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>Whether the browser of the current request is remembered. Call it at login to skip the 2FA step.</summary>
    Task<bool> IsRememberedAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>Forgets every browser of the user. Call it when the password changes or 2FA is reset.</summary>
    Task ForgetAllAsync(string userId, CancellationToken cancellationToken = default);
}
