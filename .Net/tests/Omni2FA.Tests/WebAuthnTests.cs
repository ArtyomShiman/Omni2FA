using Microsoft.Extensions.DependencyInjection;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Errors;
using Omni2FA.Core.Results;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Core.Services.WebAuthn;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public sealed class WebAuthnTests : IDisposable {
    private readonly TestHost _host = new();
    private readonly SoftwareAuthenticator _passkey = new();

    public void Dispose() {
        _passkey.Dispose();
        _host.Dispose();
    }

    [Fact]
    public async Task Passkey_enrolls_and_logs_in_and_an_assertion_works_once() {
        var methodId = await Enroll(_passkey);

        for (var login = 0; login < 2; login++) {
            var assertion = _passkey.Sign(await StartLogin(methodId));
            var results = await _host.InParallel(5, _ => Verify(methodId, assertion));

            Assert.Single(results, result => result.IsSuccess);
        }
    }

    [Fact]
    public async Task Foreign_key_and_foreign_origin_are_rejected() {
        var methodId = await Enroll(_passkey);
        using var stranger = new SoftwareAuthenticator();
        using var phishing = new SoftwareAuthenticator(origin: "https://evil.example");

        var byStranger = await Verify(methodId, stranger.Sign(await StartLogin(methodId)));
        var enrolledFromPhishing = await Confirm(phishing);

        Assert.Equal(Omni2FaErrorCodes.WebAuthnVerificationFailed, byStranger.ErrorCode);
        Assert.Equal(Omni2FaErrorCodes.WebAuthnVerificationFailed, enrolledFromPhishing.ErrorCode);
    }

    [Fact]
    public async Task Cloned_key_with_an_old_counter_is_rejected() {
        var methodId = await Enroll(_passkey);
        _passkey.SignCount = 10;
        Assert.True((await Verify(methodId, _passkey.Sign(await StartLogin(methodId)))).IsSuccess);

        _passkey.SignCount = 5;
        Assert.False((await Verify(methodId, _passkey.Sign(await StartLogin(methodId)))).IsSuccess);
    }

    public static TheoryData<string> Malformed => new() {
        "",
        "{bad",
        "null",
        "[]",
        "{}",
        """{"id":"AQ","rawId":"AQ","type":"public-key"}""",
        """{"id":"AQ","rawId":"AQ","type":"public-key","response":{}}""",
        """{"id":"!!","rawId":"!!","type":"public-key","response":{"attestationObject":"!","clientDataJSON":"!","authenticatorData":"!","signature":"!"}}""",
        """{"id":"AQ","rawId":"AQ","type":"public-key","response":{"attestationObject":"AQ","clientDataJSON":"AQ","authenticatorData":"AQ","signature":"AQ"}}""",
        """{"id":"AQ","rawId":"AQ","type":"public-key","response":{"attestationObject":"v_8","clientDataJSON":"e30","authenticatorData":"","signature":""}}""",
    };

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task Malformed_input_is_a_failed_check_and_not_a_crash(string body) {
        var ceremony = _host.Services.GetRequiredService<IWebAuthnCeremonyService>();
        var user = new WebAuthnUserInfo { UserId = "u", Name = "u", DisplayName = "u" };
        var stored = new WebAuthnStoredCredential { CredentialId = new byte[] { 1 }, PublicKey = new byte[] { 1 }, SignCount = 0 };

        var creation = ceremony.CreateAttestationOptions(user, new List<byte[]>());
        var assertion = ceremony.CreateAssertionOptions(new List<byte[]> { new byte[] { 1 } });

        Assert.Null(await ceremony.VerifyAttestationAsync(creation.OptionsJson, body, (_, _) => Task.FromResult(true)));
        Assert.Null(await ceremony.VerifyAssertionAsync(assertion.OptionsJson, body, stored));
    }

    [Fact]
    public async Task Truncated_or_corrupted_registration_is_a_failed_check_and_not_a_crash() {
        var ceremony = _host.Services.GetRequiredService<IWebAuthnCeremonyService>();
        var user = new WebAuthnUserInfo { UserId = "u", Name = "u", DisplayName = "u" };
        var options = ceremony.CreateAttestationOptions(user, new List<byte[]>()).OptionsJson;
        var node = System.Text.Json.Nodes.JsonNode.Parse(_passkey.Register(options))!;
        var original = node["response"]!["attestationObject"]!.GetValue<string>();

        for (var length = 0; length < original.Length; length += 4) {
            node["response"]!["attestationObject"] = original[..length];
            Assert.Null(await ceremony.VerifyAttestationAsync(options, node.ToJsonString(), (_, _) => Task.FromResult(true)));
        }
        for (var position = 0; position < original.Length - 1; position++) {
            node["response"]!["attestationObject"] = original[..position] + "_" + original[(position + 1)..];
            // Some flips are valid without attestation; only exceptions fail.
            await ceremony.VerifyAttestationAsync(options, node.ToJsonString(), (_, _) => Task.FromResult(true));
        }
    }

    private async Task<Guid> Enroll(SoftwareAuthenticator passkey) {
        var result = await Confirm(passkey);
        Assert.True(result.IsSuccess, result.ErrorCode);
        return result.Value!.MethodId;
    }

    private Task<Result<MethodCreatedResponse>> Confirm(SoftwareAuthenticator passkey) {
        return _host.InScope(async sp => {
            var service = sp.GetRequiredService<IWebAuthnEnrollmentService>();
            var start = (await service.StartAsync("u", "u")).Value!;
            var request = new WebAuthnEnrollConfirmRequest { EnrollmentId = start.EnrollmentId, AttestationResponseJson = passkey.Register(start.OptionsJson) };
            return await service.ConfirmAsync("u", request);
        });
    }

    private Task<string> StartLogin(Guid methodId) {
        return _host.InScope(async sp => {
            var started = await sp.GetRequiredService<ITwoFactorChallengeService>().StartAsync("u", new ChallengeStartRequest { MethodId = methodId });
            return started.Value!.OptionsJson!;
        });
    }

    private Task<Result<VerifySuccessResponse>> Verify(Guid methodId, string assertion) {
        return _host.InScope(sp => sp.GetRequiredService<ITwoFactorChallengeService>()
            .VerifyAsync("u", new ChallengeVerifyRequest { MethodId = methodId, AssertionResponseJson = assertion }));
    }
}
