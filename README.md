# SafeVault — Secure Web Application

A secure ASP.NET Core MVC web app demonstrating fixes for:
- **SQL Injection** via EF Core parameterized queries
- **XSS (Cross-Site Scripting)** via HtmlSanitizer + CSP headers
- **CSRF** via AntiForgery tokens
- **IDOR** via user-scoped data access
- **Insecure auth** via BCrypt hashing + HttpOnly cookies

## Project Structure

```
SafeVault/
├── SafeVault.Web/              # ASP.NET Core MVC app
│   ├── Controllers/            # AccountController, HomeController
│   ├── Models/                 # User, VaultNote, ViewModels
│   ├── Data/                   # EF Core DbContext (SQLite)
│   ├── Services/               # UserService, NoteService
│   ├── Views/                  # Razor views (Account, Home, Shared)
│   └── Program.cs              # Security headers, auth config
│
├── SafeVault.Tests/            # xUnit test project
│   ├── SqlInjectionTests.cs    # 6 SQL injection attack simulations
│   └── XssTests.cs             # 8 XSS/IDOR attack simulations
│
├── docs/
│   └── CopilotReflectiveSummary.md  # How Copilot assisted
│
└── SafeVault.sln
```

## Security Fixes Applied

| Vulnerability | Fix Applied |
|---|---|
| SQL Injection (login) | EF Core LINQ — parameterized queries |
| SQL Injection (UNION/DROP) | No raw SQL anywhere in codebase |
| Stored XSS | `HtmlSanitizer` strips dangerous tags before DB save |
| Reflected XSS | Razor `@` syntax HTML-encodes all output by default |
| CSRF | `[ValidateAntiForgeryToken]` on all POST actions |
| IDOR | Notes always filtered by `userId` — can't access others' data |
| Weak passwords | BCrypt hashing with work factor 12 |
| Session hijacking | `HttpOnly` + `SameSite=Strict` cookies |
| Clickjacking | `X-Frame-Options: DENY` header |
| MIME sniffing | `X-Content-Type-Options: nosniff` header |
| Inline script injection | Content Security Policy header |

## How to Run

### Prerequisites
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### Run the Web App
```bash
cd SafeVault.Web
dotnet restore
dotnet run
```
App available at: `https://localhost:5001`

### Run the Tests
```bash
cd SafeVault.Tests
dotnet test --verbosity normal
```

Expected: **14 tests pass** (6 SQL injection + 8 XSS/IDOR)

## How Copilot Was Used

See [`docs/CopilotReflectiveSummary.md`](docs/CopilotReflectiveSummary.md) for the full reflective summary.

**In brief:**
1. Copilot analyzed the codebase and identified SQL concatenation + missing XSS sanitization
2. Suggested EF Core parameterized queries as the SQL injection fix
3. Recommended `HtmlSanitizer` + CSP headers for XSS mitigation
4. Scaffolded the full security test suite with realistic attack payloads
