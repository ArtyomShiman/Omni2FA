using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

public class VerifiedTokenRedeemer : IVerifiedTokenRedeemer {
    private readonly IPreAuthTokenIssuer _tokens;
    private readonly IStepUpNonceStore _nonces;

    public VerifiedTokenRedeemer(IPreAuthTokenIssuer tokens, IStepUpNonceStore nonces) {
        _tokens = tokens;
        _nonces = nonces;
    }

    public async Task<string?> RedeemAsync(string? token, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(token)) {
            return null;
        }
        var claims = _tokens.ReadVerified(token);
        if (claims is null) {
            return null;
        }
        var isFirstUse = await _nonces.TryConsumeAsync(claims.Jti, claims.ExpiresAt, cancellationToken).ConfigureAwait(false);
        return isFirstUse ? claims.UserId : null;
    }
}
