using Microsoft.EntityFrameworkCore;
using SafeVault.Web.Data;
using SafeVault.Web.Models;

namespace SafeVault.Web.Services;

public interface IUserService
{
    /// <summary>Authenticate user. Uses EF Core parameterized queries — no SQL injection risk.</summary>
    Task<User?> AuthenticateAsync(string email, string password);

    /// <summary>Register a new user with hashed password.</summary>
    Task<(bool Success, string Error)> RegisterAsync(string username, string email, string password);

    Task<User?> GetByIdAsync(int id);
}

public class UserService : IUserService
{
    private readonly AppDbContext _db;

    public UserService(AppDbContext db) => _db = db;

    public async Task<User?> AuthenticateAsync(string email, string password)
    {
        // ✅ SECURE: EF Core generates parameterized SQL — email value is never concatenated
        // VULNERABLE version would be: $"SELECT * FROM Users WHERE Email = '{email}'"
        var user = await _db.Users
            .FirstOrDefaultAsync(u => u.Email == email);

        if (user == null) return null;

        // ✅ SECURE: BCrypt constant-time comparison prevents timing attacks
        return BCrypt.Net.BCrypt.Verify(password, user.PasswordHash) ? user : null;
    }

    public async Task<(bool Success, string Error)> RegisterAsync(string username, string email, string password)
    {
        if (await _db.Users.AnyAsync(u => u.Email == email))
            return (false, "Email already registered.");

        var user = new User
        {
            Username = username,
            Email = email,
            // ✅ SECURE: BCrypt hashing with work factor 12
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(password, workFactor: 12)
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return (true, "");
    }

    public async Task<User?> GetByIdAsync(int id) =>
        await _db.Users.FindAsync(id);
}
