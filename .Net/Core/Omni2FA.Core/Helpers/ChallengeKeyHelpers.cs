using System.Security.Cryptography;
using System.Text;

namespace Omni2FA.Core.Helpers;

/// <summary>Deterministic row ids: the primary key enforces uniqueness.</summary>
public static class ChallengeKeyHelpers {
    public static Guid Derive(string purpose, params string[] parts) {
        var text = purpose + "|" + string.Join('|', parts);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return new Guid(hash.AsSpan(0, 16));
    }
}
