using Microsoft.Extensions.Options;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Errors;
using Omni2FA.Core.Results;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Stores;

namespace Omni2FA.Core.Services;

public class EmailEnrollmentService : IEmailEnrollmentService {
    private readonly ITwoFactorMethodStore _methods;
    private readonly ITwoFactorChallengeStore _challenges;
    private readonly IEmailOtpService _emailOtp;
    private readonly IEnrollmentFinalizer _finalizer;
    private readonly int _maxVerifyAttempts;

    public EmailEnrollmentService(
        ITwoFactorMethodStore methods,
        ITwoFactorChallengeStore challenges,
        IEmailOtpService emailOtp,
        IEnrollmentFinalizer finalizer,
        IOptions<Omni2FaOptions> options) {
        _methods = methods;
        _challenges = challenges;
        _emailOtp = emailOtp;
        _finalizer = finalizer;
        _maxVerifyAttempts = options.Value.Email.MaxVerifyAttempts;
    }

    public async Task<Result<EmailEnrollStartResponse>> StartAsync(string userId, string? email, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(email)) {
            return Result<EmailEnrollStartResponse>.Failure(Omni2FaErrorCodes.ValidationFailed, "An email address is required.");
        }

        var existing = await _methods.GetByTypeAsync(userId, TwoFactorMethodType.Email, activeOnly: true, cancellationToken).ConfigureAwait(false);
        if (existing is not null) {
            return Result<EmailEnrollStartResponse>.Failure(Omni2FaErrorCodes.TypeAlreadyEnrolled);
        }

        email = email.Trim();
        var pending = await _challenges.GetLatestActiveAsync(userId, TwoFactorChallengeKind.EnrollEmail, cancellationToken).ConfigureAwait(false);
        if (pending is not null && DateTime.UtcNow < _emailOtp.ResendAvailableAt(pending)) {
            var isSameAddress = string.Equals(pending.EmailAddress, email, StringComparison.OrdinalIgnoreCase);
            return isSameAddress
                ? Result<EmailEnrollStartResponse>.Success(BuildResponse(pending))
                : Result<EmailEnrollStartResponse>.Failure(Omni2FaErrorCodes.TooManyAttempts);
        }

        var challenge = new TwoFactorChallenge {
            Id = Guid.NewGuid(),
            UserId = userId,
            Kind = TwoFactorChallengeKind.EnrollEmail,
            EmailAddress = email,
        };
        await _emailOtp.IssueAsync(challenge, email, cancellationToken).ConfigureAwait(false);
        await _challenges.AddAndSaveAsync(challenge, cancellationToken).ConfigureAwait(false);

        return Result<EmailEnrollStartResponse>.Success(BuildResponse(challenge));
    }

    public async Task<Result<MethodCreatedResponse>> ConfirmAsync(string userId, EmailEnrollConfirmRequest request, CancellationToken cancellationToken = default) {
        var challenge = await _challenges.GetActiveEnrollmentAsync(request.EnrollmentId, userId, TwoFactorChallengeKind.EnrollEmail, cancellationToken).ConfigureAwait(false);
        if (challenge?.EmailAddress is null) {
            return Result<MethodCreatedResponse>.Failure(Omni2FaErrorCodes.ChallengeNotFound);
        }

        var isReserved = await _challenges.TryReserveAttemptAsync(challenge.Id, _maxVerifyAttempts, cancellationToken).ConfigureAwait(false);
        if (!isReserved || !_emailOtp.Verify(challenge, request.Code)) {
            return Result<MethodCreatedResponse>.Failure(Omni2FaErrorCodes.InvalidCode);
        }
        if (!await _challenges.TryConsumeAsync(challenge.Id, cancellationToken).ConfigureAwait(false)) {
            return Result<MethodCreatedResponse>.Failure(Omni2FaErrorCodes.ChallengeNotFound);
        }

        var method = new TwoFactorMethod {
            Id = Guid.NewGuid(),
            UserId = userId,
            Type = TwoFactorMethodType.Email,
            Name = request.Name,
            IsActive = true,
            CreatedAt = DateTime.UtcNow,
            EmailAddress = challenge.EmailAddress,
        };
        await _methods.AddAsync(method, cancellationToken).ConfigureAwait(false);
        await _methods.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        var response = await _finalizer.FinalizeAsync(userId, method, cancellationToken).ConfigureAwait(false);
        return Result<MethodCreatedResponse>.Success(response);
    }

    public async Task<Result<EmailEnrollStartResponse>> ResendAsync(string userId, EmailEnrollResendRequest request, CancellationToken cancellationToken = default) {
        var challenge = await _challenges.GetActiveEnrollmentAsync(request.EnrollmentId, userId, TwoFactorChallengeKind.EnrollEmail, cancellationToken).ConfigureAwait(false);
        if (challenge?.EmailAddress is null) {
            return Result<EmailEnrollStartResponse>.Failure(Omni2FaErrorCodes.ChallengeNotFound);
        }
        if (DateTime.UtcNow < _emailOtp.ResendAvailableAt(challenge)) {
            return Result<EmailEnrollStartResponse>.Failure(Omni2FaErrorCodes.TooManyAttempts);
        }

        await _emailOtp.IssueAsync(challenge, challenge.EmailAddress, cancellationToken).ConfigureAwait(false);
        await _challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        return Result<EmailEnrollStartResponse>.Success(BuildResponse(challenge));
    }

    private EmailEnrollStartResponse BuildResponse(TwoFactorChallenge challenge) {
        return new EmailEnrollStartResponse {
            EnrollmentId = challenge.Id,
            ExpiresAt = challenge.ExpiresAt,
            ResendAvailableAt = _emailOtp.ResendAvailableAt(challenge),
        };
    }
}
