using System.Security.Cryptography;
using System.Text;

namespace Omni2FA.Core.Helpers;

/// <summary>Format <c>XXXX-XXXX-XX</c>, 40 bits.</summary>
public static class RecoveryCodeHelpers {
    private const string SlowHashPrefix = "v2";
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int Iterations = 600_000;

    public static string GenerateCode() {
        var bytes = RandomNumberGenerator.GetBytes(5);
        var hex = Convert.ToHexString(bytes);
        return $"{hex[..4]}-{hex.Substring(4, 4)}-{hex.Substring(8, 2)}";
    }

    public static string Normalize(string code) {
        return code
            .Replace("-", string.Empty, StringComparison.Ordinal)
            .Replace(" ", string.Empty, StringComparison.Ordinal)
            .ToUpperInvariant();
    }

    public static string GenerateSalt() {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(SaltBytes));
    }

    /// <summary>PBKDF2: 40 bits are brute-forceable behind a fast hash.</summary>
    public static string Hash(string code, string salt) {
        var hash = Rfc2898DeriveBytes.Pbkdf2(Normalize(code), Convert.FromBase64String(salt), Iterations, HashAlgorithmName.SHA256, HashBytes);
        return $"{SlowHashPrefix}.{salt}.{Convert.ToBase64String(hash)}";
    }

    /// <summary>Index of the match or -1. One salt per set = one PBKDF2 per call.</summary>
    public static int FindMatch(string code, IReadOnlyList<string> storedHashes) {
        var hashBySalt = new Dictionary<string, string>();
        for (var i = 0; i < storedHashes.Count; i++) {
            var salt = ReadSalt(storedHashes[i]);
            if (!hashBySalt.TryGetValue(salt, out var candidate)) {
                candidate = salt.Length == 0 ? LegacyHash(code) : Hash(code, salt);
                hashBySalt[salt] = candidate;
            }
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(candidate), Encoding.UTF8.GetBytes(storedHashes[i]))) {
                return i;
            }
        }
        return -1;
    }

    private static string ReadSalt(string storedHash) {
        var parts = storedHash.Split('.');
        return parts.Length == 3 && parts[0] == SlowHashPrefix ? parts[1] : string.Empty;
    }

    // Pre-0.11.0 codes.
    private static string LegacyHash(string code) {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(Normalize(code)));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
