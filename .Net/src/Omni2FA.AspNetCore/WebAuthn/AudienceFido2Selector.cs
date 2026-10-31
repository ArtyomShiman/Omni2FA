using Fido2NetLib;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Omni2FA.AspNetCore.Routing;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Services.Interfaces;

namespace Omni2FA.AspNetCore.WebAuthn;

internal sealed class AudienceFido2Selector : IFido2Selector {
    private readonly IFido2 _shared;
    private readonly IHttpContextAccessor _httpContext;
    private readonly Dictionary<string, IFido2> _ownByAudience;

    public AudienceFido2Selector(
        IFido2 shared,
        IHttpContextAccessor httpContext,
        IOmni2FaAudienceRegistry audiences,
        IOptions<Omni2FaOptions> options) {
        _shared = shared;
        _httpContext = httpContext;

        var relyingPartyName = options.Value.WebAuthn.RelyingPartyName;
        _ownByAudience = audiences.All
            .Where(audience => !string.IsNullOrWhiteSpace(audience.WebAuthnRelyingPartyId))
            .ToDictionary(
                audience => audience.Name,
                audience => (IFido2)new Fido2(new Fido2Configuration {
                    ServerDomain = audience.WebAuthnRelyingPartyId!,
                    ServerName = relyingPartyName,
                    Origins = audience.WebAuthnOrigins!.ToHashSet(StringComparer.Ordinal),
                }),
                StringComparer.OrdinalIgnoreCase);
    }

    public IFido2 ForCurrentRequest() {
        var audienceName = _httpContext.HttpContext?.GetEndpoint()?.Metadata.GetMetadata<IOmni2FaAudienceMetadata>()?.AudienceName
            ?? Omni2FaAudienceOptions.DefaultName;
        return _ownByAudience.GetValueOrDefault(audienceName, _shared);
    }
}
