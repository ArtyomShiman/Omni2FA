using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Omni2FA.AspNetCore.EntityFrameworkCore.Extensions;
using Omni2FA.AspNetCore.Extensions;
using Omni2FA.Core.Services.Interfaces;
using Omni2FA.Tests.Support;
using Xunit;

namespace Omni2FA.Tests;

public sealed class HttpTests : IAsyncLifetime {
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"omni2fa-http-{Guid.NewGuid():N}.db");
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync() {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        builder.Services.AddDbContext<TestDbContext>(o => o.UseSqlite($"Data Source={_dbPath}"));
        builder.Services.AddOmni2Fa(o => o.PreAuth.SigningKey = new string('k', 40));
        builder.Services.AddOmni2FaEntityFrameworkStore<TestDbContext>();
        builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>("Test", null);
        builder.Services.AddAuthorization();
        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.MapOmni2Fa();
        using (var scope = _app.Services.CreateScope()) {
            await scope.ServiceProvider.GetRequiredService<TestDbContext>().Database.EnsureCreatedAsync();
        }
        await _app.StartAsync();
        _client = _app.GetTestClient();
        _client.DefaultRequestHeaders.Add("X-User", "u");
    }

    public async Task DisposeAsync() {
        _client.Dispose();
        await _app.DisposeAsync();
        SqliteConnection.ClearAllPools();
        File.Delete(_dbPath);
    }

    [Fact]
    public async Task Stolen_session_cannot_touch_the_factors_and_a_confirmation_works_once() {
        var (methodId, secret) = await EnrollTotp();

        Assert.Equal(HttpStatusCode.Forbidden, (await _client.DeleteAsync($"/api/2fa/methods/{methodId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _client.PostAsync("/api/2fa/enroll/webauthn/start", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _client.PostAsync("/api/2fa/recovery-codes/regenerate", null)).StatusCode);

        var confirmed = await _client.PostAsJsonAsync("/api/2fa/stepup/verify", new { methodId, code = TestHost.TotpCode(secret, 1) });
        var token = (await confirmed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("stepUpToken").GetString();

        Assert.Equal(HttpStatusCode.OK, await Regenerate(token));
        Assert.Equal(HttpStatusCode.Forbidden, await Regenerate(token));
    }

    [Fact]
    public async Task Login_token_is_redeemed_once() {
        var (methodId, secret) = await EnrollTotp();
        var preAuth = _app.Services.GetRequiredService<IPreAuthTokenIssuer>().Issue("u").Token;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/2fa/challenge/verify") {
            Content = JsonContent.Create(new { methodId, code = TestHost.TotpCode(secret, 1) }),
        };
        request.Headers.Authorization = new("Bearer", preAuth);

        var response = await _client.SendAsync(request);
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("verifiedToken").GetString();

        using var scope = _app.Services.CreateScope();
        var redeemer = scope.ServiceProvider.GetRequiredService<IVerifiedTokenRedeemer>();
        Assert.Equal("u", await redeemer.RedeemAsync(token));
        Assert.Null(await redeemer.RedeemAsync(token));
    }

    [Fact]
    public async Task Malformed_passkey_answers_401_and_not_500() {
        var start = await _client.PostAsync("/api/2fa/enroll/webauthn/start", null);
        var enrollmentId = (await start.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("enrollmentId").GetGuid();

        var response = await _client.PostAsJsonAsync("/api/2fa/enroll/webauthn/confirm", new { enrollmentId, attestationResponseJson = "{}" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private async Task<HttpStatusCode> Regenerate(string? token) {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/2fa/recovery-codes/regenerate");
        request.Headers.Add("X-Omni2FA-StepUp", token);
        return (await _client.SendAsync(request)).StatusCode;
    }

    private async Task<(Guid MethodId, string Secret)> EnrollTotp() {
        var start = await (await _client.PostAsync("/api/2fa/enroll/totp/start", null)).Content.ReadFromJsonAsync<JsonElement>();
        var secret = start.GetProperty("secret").GetString()!;
        var confirm = await _client.PostAsJsonAsync("/api/2fa/enroll/totp/confirm", new { enrollmentId = start.GetProperty("enrollmentId").GetGuid(), code = TestHost.TotpCode(secret) });
        var method = await confirm.Content.ReadFromJsonAsync<JsonElement>();
        return (method.GetProperty("methodId").GetGuid(), secret);
    }

    private sealed class HeaderAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> {
        public HeaderAuthHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
            : base(options, logger, encoder) { }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync() {
            var user = Request.Headers["X-User"].ToString();
            if (user.Length == 0) {
                return Task.FromResult(AuthenticateResult.NoResult());
            }
            var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, user) }, "Test");
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), "Test")));
        }
    }
}
