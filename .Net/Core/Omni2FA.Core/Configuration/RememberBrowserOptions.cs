namespace Omni2FA.Core.Configuration;

/// <summary>"Remember this browser", chosen by the user while entering a code.</summary>
public class RememberBrowserOptions {
    /// <summary>How long the browser is remembered. Zero turns the feature off.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Cookie name prefix; a per-user suffix is added.</summary>
    public string CookieName { get; set; } = "omni2fa_browser";
}
