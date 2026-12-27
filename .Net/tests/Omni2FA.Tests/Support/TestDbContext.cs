using Microsoft.EntityFrameworkCore;
using Omni2FA.AspNetCore.EntityFrameworkCore.Extensions;

namespace Omni2FA.Tests.Support;

public class TestDbContext : DbContext {
    public TestDbContext(DbContextOptions<TestDbContext> options) : base(options) { }

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        modelBuilder.ApplyOmni2FaConfiguration();
    }
}
