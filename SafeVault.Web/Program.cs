using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using SafeVault.Web.Data;
using SafeVault.Web.Services;

var builder = WebApplication.CreateBuilder(args);

// ── MVC & Views ────────────────────────────────────────────────────────────
builder.Services.AddControllersWithViews(options =>
{
    // ✅ SECURE: Global antiforgery filter — every POST requires CSRF token
    options.Filters.Add(new Microsoft.AspNetCore.Mvc.AutoValidateAntiforgeryTokenAttribute());
});

// ── Database (SQLite) ──────────────────────────────────────────────────────
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection")
        ?? "Data Source=safevault.db"));

// ── Cookie Authentication ──────────────────────────────────────────────────
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.LogoutPath = "/Account/Logout";
        options.ExpireTimeSpan = TimeSpan.FromHours(2);
        options.SlidingExpiration = true;
        // ✅ SECURE: HttpOnly prevents JavaScript from reading the auth cookie
        options.Cookie.HttpOnly = true;
        // ✅ SECURE: Strict SameSite prevents cross-site cookie sending (CSRF mitigation)
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    });

// ── App Services ───────────────────────────────────────────────────────────
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddScoped<INoteService, NoteService>();

var app = builder.Build();

// ── Security Headers ───────────────────────────────────────────────────────
app.Use(async (context, next) =>
{
    // ✅ SECURE: Content Security Policy blocks inline scripts (XSS mitigation)
    context.Response.Headers["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;";
    // ✅ SECURE: Prevents MIME sniffing attacks
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    // ✅ SECURE: Prevents clickjacking via iframes
    context.Response.Headers["X-Frame-Options"] = "DENY";
    // ✅ SECURE: Enables browser XSS filter (legacy browsers)
    context.Response.Headers["X-XSS-Protection"] = "1; mode=block";
    await next();
});

if (!app.Environment.IsDevelopment())
    app.UseHsts();

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

// ── Auto-create DB ─────────────────────────────────────────────────────────
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
}

app.Run();
