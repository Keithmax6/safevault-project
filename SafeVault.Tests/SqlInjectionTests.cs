using Microsoft.EntityFrameworkCore;
using SafeVault.Web.Data;
using SafeVault.Web.Models;
using SafeVault.Web.Services;
using Xunit;

namespace SafeVault.Tests;

/// <summary>
/// Tests that verify SQL injection attacks are blocked by EF Core
/// parameterized queries. These simulate real attack payloads.
/// </summary>
public class SqlInjectionTests
{
    private static AppDbContext CreateDb()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new AppDbContext(options);
    }

    private static async Task<UserService> CreateServiceWithUser(AppDbContext db,
        string email = "test@example.com", string password = "SecurePass123!")
    {
        var svc = new UserService(db);
        await svc.RegisterAsync("TestUser", email, password);
        return svc;
    }

    // ── Attack Scenario 1: Classic login bypass ──────────────────────────────

    [Fact(DisplayName = "SQL injection login bypass is blocked")]
    public async Task LoginBypass_ClassicPayload_IsBlocked()
    {
        // Arrange
        var db = CreateDb();
        var svc = await CreateServiceWithUser(db);

        // Attack: ' OR '1'='1 — would bypass WHERE clause in raw SQL
        var attackEmail = "' OR '1'='1' --";
        var attackPassword = "anything";

        // Act
        var result = await svc.AuthenticateAsync(attackEmail, attackPassword);

        // Assert: EF Core treats the entire string as a literal parameter value
        Assert.Null(result);
    }

    // ── Attack Scenario 2: UNION-based data extraction ───────────────────────

    [Fact(DisplayName = "UNION-based SQL injection returns no data")]
    public async Task UnionInjection_IsBlocked()
    {
        var db = CreateDb();
        var svc = await CreateServiceWithUser(db);

        // Attack: tries to union-select all users
        var attackEmail = "x' UNION SELECT Id, Username, Email, PasswordHash, Role, CreatedAt FROM Users --";

        var result = await svc.AuthenticateAsync(attackEmail, "pass");
        Assert.Null(result);
    }

    // ── Attack Scenario 3: DROP TABLE attempt ───────────────────────────────

    [Fact(DisplayName = "DROP TABLE injection does not delete data")]
    public async Task DropTable_Injection_IsBlocked()
    {
        var db = CreateDb();
        var svc = await CreateServiceWithUser(db);

        var attackEmail = "x'; DROP TABLE Users; --";

        // Act: should not throw and should return null (not crash)
        var result = await svc.AuthenticateAsync(attackEmail, "pass");

        // Assert: DB still intact
        Assert.Null(result);
        var count = await db.Users.CountAsync();
        Assert.Equal(1, count); // user still exists
    }

    // ── Attack Scenario 4: Tautology injection ──────────────────────────────

    [Fact(DisplayName = "Tautology injection does not authenticate")]
    public async Task TautologyInjection_IsBlocked()
    {
        var db = CreateDb();
        var svc = await CreateServiceWithUser(db, "real@example.com", "RealPass1!");

        // Attack: always-true condition
        var attackEmail = "real@example.com' OR 1=1 --";

        var result = await svc.AuthenticateAsync(attackEmail, "wrongpass");
        Assert.Null(result);
    }

    // ── Positive: Legitimate login still works ───────────────────────────────

    [Fact(DisplayName = "Legitimate login succeeds after security fixes")]
    public async Task LegitimateLogin_Succeeds()
    {
        var db = CreateDb();
        var svc = await CreateServiceWithUser(db, "user@example.com", "ValidPass99!");

        var result = await svc.AuthenticateAsync("user@example.com", "ValidPass99!");

        Assert.NotNull(result);
        Assert.Equal("user@example.com", result.Email);
    }

    // ── Null/Empty input handled gracefully ──────────────────────────────────

    [Theory(DisplayName = "Null or empty inputs do not cause exceptions")]
    [InlineData("", "")]
    [InlineData(null!, "pass")]
    [InlineData("email@x.com", null!)]
    public async Task NullOrEmptyInputs_HandledGracefully(string email, string password)
    {
        var db = CreateDb();
        var svc = new UserService(db);

        // Should not throw — just return null
        var result = await Record.ExceptionAsync(() => svc.AuthenticateAsync(email, password));
        Assert.Null(result);
    }
}
