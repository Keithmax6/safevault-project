using Ganss.Xss;
using Microsoft.EntityFrameworkCore;
using SafeVault.Web.Data;
using SafeVault.Web.Models;

namespace SafeVault.Web.Services;

public interface INoteService
{
    Task<List<VaultNote>> GetUserNotesAsync(int userId);
    Task<VaultNote?> GetNoteAsync(int noteId, int userId);
    Task<VaultNote> CreateNoteAsync(int userId, string title, string rawContent);
    Task<bool> UpdateNoteAsync(int noteId, int userId, string title, string rawContent);
    Task<bool> DeleteNoteAsync(int noteId, int userId);
}

public class NoteService : INoteService
{
    private readonly AppDbContext _db;

    // ✅ SECURE: HtmlSanitizer strips dangerous tags/attributes before storage
    // This prevents stored XSS attacks where malicious scripts are saved to the DB
    private static readonly HtmlSanitizer _sanitizer = new HtmlSanitizer();

    public NoteService(AppDbContext db) => _db = db;

    private static string SanitizeContent(string rawHtml)
    {
        // ✅ SECURE: Removes <script>, onerror=, javascript: href, etc.
        // VULNERABLE version would be: return rawHtml; (storing unsanitized input)
        return _sanitizer.Sanitize(rawHtml);
    }

    public async Task<List<VaultNote>> GetUserNotesAsync(int userId) =>
        // ✅ SECURE: userId is a typed int — EF parameterizes it automatically
        await _db.VaultNotes
            .Where(n => n.UserId == userId)
            .OrderByDescending(n => n.CreatedAt)
            .ToListAsync();

    public async Task<VaultNote?> GetNoteAsync(int noteId, int userId) =>
        // ✅ SECURE: Both noteId and userId are validated — prevents IDOR attacks
        await _db.VaultNotes
            .FirstOrDefaultAsync(n => n.Id == noteId && n.UserId == userId);

    public async Task<VaultNote> CreateNoteAsync(int userId, string title, string rawContent)
    {
        var note = new VaultNote
        {
            UserId = userId,
            Title = title.Trim(),
            // ✅ SECURE: Content sanitized before storing
            Content = SanitizeContent(rawContent)
        };

        _db.VaultNotes.Add(note);
        await _db.SaveChangesAsync();
        return note;
    }

    public async Task<bool> UpdateNoteAsync(int noteId, int userId, string title, string rawContent)
    {
        var note = await GetNoteAsync(noteId, userId);
        if (note == null) return false;

        note.Title = title.Trim();
        note.Content = SanitizeContent(rawContent);
        return await _db.SaveChangesAsync() > 0;
    }

    public async Task<bool> DeleteNoteAsync(int noteId, int userId)
    {
        var note = await GetNoteAsync(noteId, userId);
        if (note == null) return false;

        _db.VaultNotes.Remove(note);
        return await _db.SaveChangesAsync() > 0;
    }
}
