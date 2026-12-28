using Fido2NetLib;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Omni2FA.AspNetCore.Audit;
using Omni2FA.AspNetCore.Email;
using Omni2FA.AspNetCore.Filters;
using Omni2FA.AspNetCore.Internal;
using Omni2FA.AspNetCore.Services;
using Omni2FA.AspNetCore.Services.Interfaces;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Services;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;
using Omni2FA.AspNetCore.WebAuthn;

namespace Omni2FA.AspNetCore.Extensions;

public static class ServiceCollectionExtensions {
    /// <summary>Registers core services and the adapter. The store is registered separately.</summary>
    public static IServiceCollection AddOmni2Fa(this IServiceCollection services, Action<Omni2FaOptions>? configure = null) {
        var options = services.AddOptions<Omni2FaOptions>();
        if (configure is not null) {
            options.Configure(configure);
        }
        options
            .Validate(o => o.PreAuth.SigningKey.Length >= 32, "Omni2Fa:PreAuth:SigningKey must be at least 32 characters (HMAC-SHA256 signing key).")
            .Validate(HasUniqueAudienceNames, "Omni2Fa:AspNetCore:Audiences must have unique Name values.")
            .Validate(HasUniqueAudienceRoutePrefixes, "Each Omni2Fa audience needs its own RoutePrefix — two mounts on the same path collide.")
            .Validate(NonDefaultAudiencesHaveSubjectPrefix, "Every Omni2Fa audience other than 'default' must set SubjectPrefix — without it, equal ids of two populations share their 2FA methods.")
            .Validate(AudienceSubjectPrefixesDoNotOverlap, "No Omni2Fa audience's SubjectPrefix may equal or begin with another's — a subject would belong to two populations.")
            .Validate(o => o.Totp.MaxVerifyAttempts > 0 && o.Email.MaxVerifyAttempts > 0 && o.RateLimit.MaxWrongCodesPerDay > 0, "Omni2Fa attempt limits (Totp:MaxVerifyAttempts, Email:MaxVerifyAttempts, RateLimit:MaxWrongCodesPerDay) must be positive.")
            .Validate(o => o.Totp.AttemptWindow > TimeSpan.Zero, "Omni2Fa:Totp:AttemptWindow must be positive.")
            .Validate(NonDefaultAudiencesHaveRoutePrefix, "Every Omni2Fa audience other than 'default' must set RoutePrefix (the default one inherits Omni2Fa:AspNetCore:RoutePrefix).")
            .Validate(AudienceRelyingPartiesAreComplete, "An Omni2Fa audience must set WebAuthnRelyingPartyId and WebAuthnOrigins together.")
            .Validate(AudienceOriginsMatchRelyingParty, "Each Omni2Fa audience's WebAuthnOrigins must be on its WebAuthnRelyingPartyId or a subdomain of it; a single-label id such as 'localhost' covers only itself.")
            .Validate(o => o.StepUp.GraceWindow >= TimeSpan.Zero, "Omni2Fa:StepUp:GraceWindow must not be negative (zero means every sensitive action confirms separately).")
            .Validate(o => o.StepUp.GraceWindow <= o.StepUp.Ttl, "Omni2Fa:StepUp:GraceWindow must not exceed Omni2Fa:StepUp:Ttl — the token expires first, so the longer window is a lie.")
            .Validate(o => o.RememberBrowser.Lifetime >= TimeSpan.Zero, "Omni2Fa:RememberBrowser:Lifetime must not be negative (zero turns the feature off).")
            .ValidateOnStart();

        services.AddHttpContextAccessor();

        services.AddSingleton<IOmni2FaAudienceRegistry, Omni2FaAudienceRegistry>();

        services.AddSingleton<ITotpService, TotpService>();
        services.AddSingleton<ISecretProtector, DataProtectionSecretProtector>();

        services.TryAddScoped<IStepUpNonceStore, ChallengeNonceStore>();
        services.AddScoped<ITwoFactorTokenService, TwoFactorTokenService>();
        services.AddScoped<IVerificationGuard, VerificationGuard>();
        services.AddScoped<IRememberedBrowserService, RememberedBrowserService>();
        services.AddScoped<IStepUpEvaluator, StepUpEvaluator>();

        services.AddScoped<ITwoFactorMethodService, TwoFactorMethodService>();
        services.AddScoped<ITotpEnrollmentService, TotpEnrollmentService>();
        services.AddScoped<ITwoFactorChallengeService, TwoFactorChallengeService>();
        services.AddScoped<IEmailEnrollmentService, EmailEnrollmentService>();
        services.AddScoped<IRecoveryCodeService, RecoveryCodeService>();
        services.AddScoped<IEnrollmentFinalizer, EnrollmentFinalizer>();

        services.TryAddSingleton<IOmni2FaAuditSink, LoggerAuditSink>();
        services.AddSingleton<Omni2FaRateLimiter>();
        services.AddSingleton<RateLimitFilter>();

        services.AddHostedService<ChallengePurgeBackgroundService>();

        services.TryAddSingleton<IEmailMessageBuilder, DefaultEmailMessageBuilder>();
        services.TryAddSingleton<IEmailSender, SmtpEmailSender>();
        services.AddScoped<IEmailOtpService, EmailOtpService>();

        services.AddSingleton<EmailDispatchChannel>();
        services.AddScoped<IEmailDispatcher, EmailDispatcher>();
        services.AddHostedService<EmailDispatchBackgroundService>();

        services.TryAddSingleton<IFido2>(sp => {
            var webAuthn = sp.GetRequiredService<IOptions<Omni2FaOptions>>().Value.WebAuthn;
            return new Fido2(new Fido2Configuration {
                RPID = webAuthn.RelyingPartyId,
                RPName = webAuthn.RelyingPartyName,
                Origins = webAuthn.Origins.ToHashSet(StringComparer.Ordinal),
            });
        });
        services.TryAddSingleton<IFido2Selector, AudienceFido2Selector>();
        services.TryAddSingleton<IWebAuthnCeremonyService, Fido2WebAuthnCeremonyService>();
        services.AddScoped<IWebAuthnEnrollmentService, WebAuthnEnrollmentService>();

        services.TryAddSingleton<IUserContextAccessor, UserContextAccessor>();

        services.AddSingleton<PreAuthFilter>();

        return services;
    }

    private static bool HasUniqueAudienceNames(Omni2FaOptions options) {
        var names = options.AspNetCore.Audiences.Select(a => a.Name).ToList();
        return names.Distinct(StringComparer.OrdinalIgnoreCase).Count() == names.Count;
    }

    private static bool HasUniqueAudienceRoutePrefixes(Omni2FaOptions options) {
        var prefixes = options.AspNetCore.Audiences
            .Select(a => string.IsNullOrWhiteSpace(a.RoutePrefix) ? options.AspNetCore.RoutePrefix : a.RoutePrefix)
            .ToList();
        if (!options.AspNetCore.Audiences.Any(a => string.Equals(a.Name, Omni2FaAudienceOptions.DefaultName, StringComparison.OrdinalIgnoreCase))) {
            prefixes.Add(options.AspNetCore.RoutePrefix);
        }
        return prefixes.Distinct(StringComparer.OrdinalIgnoreCase).Count() == prefixes.Count;
    }

    private static bool NonDefaultAudiencesHaveSubjectPrefix(Omni2FaOptions options) {
        return options.AspNetCore.Audiences.All(a =>
            string.Equals(a.Name, Omni2FaAudienceOptions.DefaultName, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(a.SubjectPrefix));
    }

    private static bool AudienceSubjectPrefixesDoNotOverlap(Omni2FaOptions options) {
        var prefixes = options.AspNetCore.Audiences
            .Where(a => !string.IsNullOrEmpty(a.SubjectPrefix))
            .Select(a => a.SubjectPrefix!)
            .Order(StringComparer.Ordinal)
            .ToList();
        // Sorted: overlapping prefixes are adjacent.
        for (var i = 1; i < prefixes.Count; i++) {
            if (prefixes[i].StartsWith(prefixes[i - 1], StringComparison.Ordinal)) {
                return false;
            }
        }
        return true;
    }

    private static bool NonDefaultAudiencesHaveRoutePrefix(Omni2FaOptions options) {
        return options.AspNetCore.Audiences.All(a =>
            string.Equals(a.Name, Omni2FaAudienceOptions.DefaultName, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(a.RoutePrefix));
    }

    private static bool AudienceRelyingPartiesAreComplete(Omni2FaOptions options) {
        return options.AspNetCore.Audiences.All(a =>
            string.IsNullOrWhiteSpace(a.WebAuthnRelyingPartyId) == (a.WebAuthnOrigins is not { Count: > 0 }));
    }

    private static bool AudienceOriginsMatchRelyingParty(Omni2FaOptions options) {
        return options.AspNetCore.Audiences
            .Where(a => !string.IsNullOrWhiteSpace(a.WebAuthnRelyingPartyId) && a.WebAuthnOrigins is not null)
            .All(a => a.WebAuthnOrigins!.All(origin => IsOriginOfRelyingParty(origin, a.WebAuthnRelyingPartyId!)));
    }

    private static bool IsOriginOfRelyingParty(string origin, string relyingPartyId) {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)) {
            return false;
        }

        var isExactHost = string.Equals(uri.Host, relyingPartyId, StringComparison.OrdinalIgnoreCase);
        var isMultiLabelId = relyingPartyId.Contains('.');
        var isSubdomain = isMultiLabelId && uri.Host.EndsWith($".{relyingPartyId}", StringComparison.OrdinalIgnoreCase);
        return isExactHost || isSubdomain;
    }
}
