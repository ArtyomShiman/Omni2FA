namespace Omni2FA.Core.Enums;

internal enum CodeVerdict {
    Accepted,
    Rejected,
    /// <summary>Code was not checked.</summary>
    LimitReached,
}
