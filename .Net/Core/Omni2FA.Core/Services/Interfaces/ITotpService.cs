namespace Omni2FA.Core.Services.Interfaces;

public interface ITotpService {
    /// <summary>Base32.</summary>
    string GenerateSecret();

    /// <summary><c>otpauth://</c> URI for the QR code.</summary>
    string BuildOtpAuthUri(string accountLabel, string base32Secret);

    /// <summary>Matched time step, or null. The caller must mark the step as used.</summary>
    long? FindMatchingStep(string base32Secret, string code);
}
