using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Omni2FA.AspNetCore.EntityFrameworkCore.Extensions;
using Omni2FA.AspNetCore.Extensions;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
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
        builder.Services.AddControllers().AddApplicationPart(typeof(ProtectedController).Assembly);
        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.MapOmni2Fa();
        _app.MapControllers();
        var group = _app.MapGroup("/group").RequireStepUp();
        group.MapPost("/plain", () => Results.Ok());
        group.MapPost("/forced", () => Results.Ok()).RequireStepUp(force: true);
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
        using var scope = _app.Services.CreateScope();
        var tokens = scope.ServiceProvider.GetRequiredService<ITwoFactorTokenService>();
        var preAuth = tokens.IssuePreAuth("u").Token;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/2fa/challenge/verify") {
            Content = JsonContent.Create(new { methodId, code = TestHost.TotpCode(secret, 1) }),
        };
        request.Headers.Authorization = new("Bearer", preAuth);

        var response = await _client.SendAsync(request);
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("verifiedToken").GetString();

        Assert.Equal("u", await tokens.RedeemVerifiedAsync(token));
        Assert.Null(await tokens.RedeemVerifiedAsync(token));
    }

    [Theory]
    [InlineData("/controller")]
    [InlineData("/group")]
    public async Task Remembered_browser_skips_the_code_unless_forced(string root) {
        var (methodId, secret) = await EnrollTotp();
        Assert.Equal(HttpStatusCode.Forbidden, await Post(root + "/plain"));

        var confirmed = await Confirm(methodId, TestHost.TotpCode(secret, 1), rememberBrowser: true);
        var setCookie = confirmed.Headers.GetValues("Set-Cookie").Single();
        var cookie = setCookie.Split(';')[0];
        var token = await ReadStepUpToken(confirmed);

        Assert.Contains("max-age=604800", setCookie);
        Assert.Contains("httponly", setCookie);
        Assert.Contains("secure", setCookie);
        Assert.Contains("samesite=strict", setCookie);
        Assert.Equal(HttpStatusCode.OK, await Post(root + "/plain", cookie));
        Assert.Equal(HttpStatusCode.Forbidden, await Post(root + "/plain"));
        Assert.Equal(HttpStatusCode.Forbidden, await Post(root + "/forced", cookie));
        Assert.Equal(HttpStatusCode.OK, await Post(root + "/forced", cookie, token));
        Assert.Equal(HttpStatusCode.Forbidden, await Post(root + "/forced", cookie, token));
    }

    [Fact]
    public async Task Remembered_browser_does_not_open_the_2fa_settings() {
        var (methodId, secret) = await EnrollTotp();
        var cookie = await Remember(methodId, secret);

        Assert.Equal(HttpStatusCode.Forbidden, await Post("/api/2fa/recovery-codes/regenerate", cookie));
        Assert.Equal(HttpStatusCode.Forbidden, await Post("/api/2fa/enroll/webauthn/start", cookie));
    }

    [Fact]
    public async Task Browser_is_not_remembered_without_the_choice_or_with_a_wrong_code() {
        var (methodId, secret) = await EnrollTotp();
        var code = TestHost.TotpCode(secret, 1);

        var rejected = await Confirm(methodId, TestHost.WrongCode(code), rememberBrowser: true);
        var accepted = await Confirm(methodId, code, rememberBrowser: false);

        Assert.False(rejected.IsSuccessStatusCode);
        Assert.True(accepted.IsSuccessStatusCode);
        Assert.False(rejected.Headers.Contains("Set-Cookie"));
        Assert.False(accepted.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task Remembered_browser_of_one_user_does_not_work_for_another() {
        var (methodId, secret) = await EnrollTotp();
        var secretOfFirst = (await Remember(methodId, secret)).Split('=')[1];
        _client.DefaultRequestHeaders.Remove("X-User");
        _client.DefaultRequestHeaders.Add("X-User", "other");
        var (otherMethodId, otherSecret) = await EnrollTotp();
        var nameOfOther = (await Remember(otherMethodId, otherSecret)).Split('=')[0];

        Assert.Equal(HttpStatusCode.Forbidden, await Post("/group/plain", $"{nameOfOther}={secretOfFirst}"));
    }

    [Fact]
    public async Task Removing_a_method_forgets_the_browsers() {
        var (methodId, secret) = await EnrollTotp();
        await using var scope = _app.Services.CreateAsyncScope();
        var otherMethod = new TwoFactorMethod { Id = Guid.NewGuid(), UserId = "u", Type = TwoFactorMethodType.Email, IsActive = true, EmailAddress = "u@example.com", CreatedAt = DateTime.UtcNow };
        var db = scope.ServiceProvider.GetRequiredService<TestDbContext>();
        db.Add(otherMethod);
        await db.SaveChangesAsync();
        var cookie = await Remember(methodId, secret);
        Assert.Equal(HttpStatusCode.OK, await Post("/group/plain", cookie));

        var removed = await scope.ServiceProvider.GetRequiredService<ITwoFactorMethodService>().RemoveAsync("u", otherMethod.Id);

        Assert.True(removed.IsSuccess);
        Assert.Equal(HttpStatusCode.Forbidden, await Post("/group/plain", cookie));
    }

    [Fact]
    public async Task Expired_or_disabled_browser_is_asked_again() {
        var (methodId, secret) = await EnrollTotp();
        var cookie = await Remember(methodId, secret);
        var options = _app.Services.GetRequiredService<IOptions<Omni2FaOptions>>().Value.RememberBrowser;

        options.Lifetime = TimeSpan.Zero;
        Assert.Equal(HttpStatusCode.Forbidden, await Post("/group/plain", cookie));

        options.Lifetime = TimeSpan.FromDays(7);
        Assert.Equal(HttpStatusCode.OK, await Post("/group/plain", cookie));
        await using var scope = _app.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<TestDbContext>().Set<TwoFactorChallenge>()
            .Where(c => c.Kind == TwoFactorChallengeKind.RememberedBrowser)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ExpiresAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Equal(HttpStatusCode.Forbidden, await Post("/group/plain", cookie));
    }

    [Fact]
    public async Task Login_can_remember_the_browser_too() {
        var (methodId, secret) = await EnrollTotp();
        await using var scope = _app.Services.CreateAsyncScope();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/2fa/challenge/verify") {
            Content = JsonContent.Create(new { methodId, code = TestHost.TotpCode(secret, 1), rememberBrowser = true }),
        };
        request.Headers.Authorization = new("Bearer", scope.ServiceProvider.GetRequiredService<ITwoFactorTokenService>().IssuePreAuth("u").Token);

        var response = await _client.SendAsync(request);
        var cookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];

        Assert.Equal(HttpStatusCode.OK, await Post("/group/plain", cookie));
    }

    [Fact]
    public async Task Malformed_passkey_answers_401_and_not_500() {
        var start = await _client.PostAsync("/api/2fa/enroll/webauthn/start", null);
        var enrollmentId = (await start.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("enrollmentId").GetGuid();

        var response = await _client.PostAsJsonAsync("/api/2fa/enroll/webauthn/confirm", new { enrollmentId, attestationResponseJson = "{}" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private async Task<HttpStatusCode> Post(string path, string? cookie = null, string? token = null) {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        if (cookie is not null) {
            request.Headers.Add("Cookie", cookie);
        }
        if (token is not null) {
            request.Headers.Add("X-Omni2FA-StepUp", token);
        }
        return (await _client.SendAsync(request)).StatusCode;
    }

    private Task<HttpResponseMessage> Confirm(Guid methodId, string code, bool rememberBrowser) {
        return _client.PostAsJsonAsync("/api/2fa/stepup/verify", new { methodId, code, rememberBrowser });
    }

    private async Task<string> Remember(Guid methodId, string secret) {
        var confirmed = await Confirm(methodId, TestHost.TotpCode(secret, 1), rememberBrowser: true);
        return confirmed.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    }

    private static async Task<string?> ReadStepUpToken(HttpResponseMessage response) {
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("stepUpToken").GetString();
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
