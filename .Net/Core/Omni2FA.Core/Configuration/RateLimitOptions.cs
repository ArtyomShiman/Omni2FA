namespace Omni2FA.Core.Configuration;

/// <summary>Per-IP fixed-window limit on code endpoints. IPv6 is keyed by /64.</summary>
public class RateLimitOptions {
    /// <summary>Disables the per-IP limiter only.</summary>
    public bool Enabled { get; set; } = true;

    public int PermitLimit { get; set; } = 20;

    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Wrong codes per method per UTC day; a correct code resets it. Independent of <see cref="Enabled"/>.</summary>
    public int MaxWrongCodesPerDay { get; set; } = 100;
}
