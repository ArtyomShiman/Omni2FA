namespace Omni2FA.Core.Configuration;

/// <summary>A user population with its own login, endpoint mount and subject namespace.</summary>
public class Omni2FaAudienceOptions {
    /// <summary>Name of the implicit audience.</summary>
    public const string DefaultName = "default";

    /// <summary>Unique key used by <c>MapOmni2Fa</c> and <c>[Omni2FaAudience]</c>.</summary>
    public string Name { get; set; } = DefaultName;

    /// <summary>Endpoint mount point. Unique; required for every audience but the default.</summary>
    public string RoutePrefix { get; set; } = string.Empty;

    /// <summary>Prepended to user ids (<c>customer:</c> → <c>customer:42</c>). Required for non-default audiences; prefixes must not overlap.</summary>
    public string? SubjectPrefix { get; set; }

    /// <summary>Comma-separated schemes for session endpoints; null = host default. Not applied to <c>/challenge/*</c>.</summary>
    public string? AuthenticationSchemes { get; set; }

    /// <summary>Policy for session endpoints; null = authenticated user.</summary>
    public string? AuthorizationPolicy { get; set; }

    /// <summary>Own relying-party id; null shares <see cref="WebAuthnOptions.RelyingPartyId"/>.</summary>
    public string? WebAuthnRelyingPartyId { get; set; }

    /// <summary>Origins for <see cref="WebAuthnRelyingPartyId"/>, with scheme and port.</summary>
    public IList<string>? WebAuthnOrigins { get; set; }
}
