using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Omni2FA.AspNetCore.EntityFrameworkCore.Extensions;
using Omni2FA.AspNetCore.Extensions;
using Omni2FA.Core.Configuration;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Entities;
using Omni2FA.Core.Enums;
using Omni2FA.Core.Services.Interfaces;
using OtpNet;

namespace Omni2FA.Tests.Support;

/// <summary>Real services over file-based SQLite; one scope per call.</summary>
public sealed class TestHost : IDisposable {
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"omni2fa-test-{Guid.NewGuid():N}.db");
    private readonly ServiceProvider _provider;

    public CapturingEmailSender Email { get; } = new();
    public CapturingAuditSink Audit { get; } = new();
    public IServiceProvider Services => _provider;

    public TestHost(Action<Omni2FaOptions>? configure = null) {
        var services = new ServiceCollection();
        AddTo(services, configure);
        _provider = services.BuildServiceProvider(validateScopes: true);
        using var scope = _provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<TestDbContext>().Database.EnsureCreated();
    }

    private void AddTo(IServiceCollection services, Action<Omni2FaOptions>? configure) {
        services.AddLogging();
        services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        services.AddDbContext<TestDbContext>(o => o.UseSqlite($"Data Source={_dbPath};Default Timeout=30"));
        services.AddSingleton<IEmailSender>(Email);
        services.AddSingleton<IOmni2FaAuditSink>(Audit);
        services.AddOmni2Fa(o => {
            o.PreAuth.SigningKey = new string('k', 40);
            o.Email.BackgroundDelivery = false;
            // Avoids window rollover mid-test.
            o.Totp.AttemptWindow = TimeSpan.FromDays(3650);
            configure?.Invoke(o);
        });
        services.AddOmni2FaEntityFrameworkStore<TestDbContext>();
    }

    public async Task<T> InScope<T>(Func<IServiceProvider, Task<T>> action) {
        using var scope = _provider.CreateScope();
        return await action(scope.ServiceProvider);
    }

    public Task<T[]> InParallel<T>(int count, Func<int, Task<T>> action) {
        return Task.WhenAll(Enumerable.Range(0, count).Select(i => Task.Run(() => action(i))));
    }

    public async Task<(Guid MethodId, string Secret)> AddTotp(string userId) {
        var secret = Services.GetRequiredService<ITotpService>().GenerateSecret();
        var protector = Services.GetRequiredService<ISecretProtector>();
        var method = new TwoFactorMethod {
            Id = Guid.NewGuid(),
            UserId = userId,
            Type = TwoFactorMethodType.Totp,
            IsActive = true,
            TotpSecret = protector.Protect(secret),
        };
        await AddMethod(method);
        return (method.Id, secret);
    }

    public async Task<Guid> AddEmail(string userId) {
        var method = new TwoFactorMethod {
            Id = Guid.NewGuid(),
            UserId = userId,
            Type = TwoFactorMethodType.Email,
            IsActive = true,
            EmailAddress = $"{userId}@example.com",
        };
        await AddMethod(method);
        return method.Id;
    }

    public Task<int> AddMethod(TwoFactorMethod method) {
        return InScope(async sp => {
            method.CreatedAt = DateTime.UtcNow;
            var db = sp.GetRequiredService<TestDbContext>();
            db.Add(method);
            return await db.SaveChangesAsync();
        });
    }

    public Task<bool> Login(string userId, Guid methodId, string? code) {
        return InScope(async sp => {
            var service = sp.GetRequiredService<ITwoFactorChallengeService>();
            var result = await service.VerifyAsync(userId, new ChallengeVerifyRequest { MethodId = methodId, Code = code });
            return result.IsSuccess;
        });
    }

    public async Task<string> SendLoginCode(string userId, Guid methodId) {
        await InScope(sp => sp.GetRequiredService<ITwoFactorChallengeService>().StartAsync(userId, new ChallengeStartRequest { MethodId = methodId }));
        return LastEmailedCode();
    }

    public string LastEmailedCode() {
        var text = Email.Sent.Last().TextBody!;
        return System.Text.RegularExpressions.Regex.Match(text, @"\b\d{6}\b").Value;
    }

    public static string TotpCode(string secret, int stepOffset = 0) {
        return new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(DateTime.UtcNow.AddSeconds(30 * stepOffset));
    }

    public static string WrongCode(string rightCode) {
        return rightCode[0] == '0' ? "1" + rightCode[1..] : "0" + rightCode[1..];
    }

    public void Dispose() {
        _provider.Dispose();
        SqliteConnection.ClearAllPools();
        File.Delete(_dbPath);
    }
}
