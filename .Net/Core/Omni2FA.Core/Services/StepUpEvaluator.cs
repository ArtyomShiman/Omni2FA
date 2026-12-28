using Omni2FA.Core.Enums;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

/// <summary>
/// Default <see cref="IStepUpEvaluator"/>. Stateless transport (a signed JWT in a header) plus a
/// single-use guard, both in <see cref="ITwoFactorTokenService"/>. Security properties:
/// the token must be valid and unexpired, its subject must match the authenticated user (a stolen
/// token cannot be replayed against a different account), and it satisfies exactly one action — unless
/// the host opened a grace window (<see cref="Configuration.StepUpOptions.GraceWindow"/>), in which
/// case the token stays usable for the actions the user takes inside it.
/// </summary>
public class StepUpEvaluator : IStepUpEvaluator {
    private readonly ITwoFactorTokenService _tokens;
    private readonly IRememberedBrowserService _browsers;
    private readonly ITwoFactorMethodStore _methods;

    public StepUpEvaluator(ITwoFactorTokenService tokens, IRememberedBrowserService browsers, ITwoFactorMethodStore methods) {
        _tokens = tokens;
        _browsers = browsers;
        _methods = methods;
    }

    public async Task<StepUpVerdict> EvaluateAsync(string userId, string? token, bool force, CancellationToken cancellationToken = default) {
        if (await _tokens.RedeemStepUpAsync(userId, token, cancellationToken).ConfigureAwait(false)) {
            return StepUpVerdict.Satisfied;
        }
        if (!force && await _browsers.IsRememberedAsync(userId, cancellationToken).ConfigureAwait(false)) {
            return StepUpVerdict.Satisfied;
        }

        // No usable token. If the user has no 2FA there is nothing to step up to — let it through.
        var enrolled = await _methods.HasActiveMethodsAsync(userId, cancellationToken).ConfigureAwait(false);
        return enrolled ? StepUpVerdict.Required : StepUpVerdict.NotEnrolledBypass;
    }
}
