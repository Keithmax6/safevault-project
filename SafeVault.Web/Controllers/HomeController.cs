using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using SafeVault.Web.Models;
using SafeVault.Web.Services;

namespace SafeVault.Web.Controllers;

[Authorize] // ✅ SECURE: All actions require authentication
public class HomeController : Controller
{
    private readonly INoteService _noteService;

    public HomeController(INoteService noteService) => _noteService = noteService;

    private int GetUserId() =>
        int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    // ── Dashboard / Note List ──────────────────────────────────────────────

    public async Task<IActionResult> Index()
    {
        var notes = await _noteService.GetUserNotesAsync(GetUserId());
        return View(notes);
    }

    // ── Create Note ────────────────────────────────────────────────────────

    [HttpGet]
    public IActionResult Create() => View(new NoteViewModel());

    [HttpPost]
    [ValidateAntiForgeryToken] // ✅ SECURE: CSRF token validated
    public async Task<IActionResult> Create(NoteViewModel model)
    {
        if (!ModelState.IsValid) return View(model);

        // ✅ SECURE: NoteService.CreateNoteAsync sanitizes content before saving
        await _noteService.CreateNoteAsync(GetUserId(), model.Title, model.Content);
        return RedirectToAction(nameof(Index));
    }

    // ── View Note ──────────────────────────────────────────────────────────

    public async Task<IActionResult> Details(int id)
    {
        // ✅ SECURE: GetNoteAsync checks userId — prevents IDOR (other users' notes)
        var note = await _noteService.GetNoteAsync(id, GetUserId());
        if (note == null) return NotFound();
        return View(note);
    }

    // ── Edit Note ──────────────────────────────────────────────────────────

    [HttpGet]
    public async Task<IActionResult> Edit(int id)
    {
        var note = await _noteService.GetNoteAsync(id, GetUserId());
        if (note == null) return NotFound();
        return View(new NoteViewModel { Title = note.Title, Content = note.Content });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Edit(int id, NoteViewModel model)
    {
        if (!ModelState.IsValid) return View(model);
        var updated = await _noteService.UpdateNoteAsync(id, GetUserId(), model.Title, model.Content);
        if (!updated) return NotFound();
        return RedirectToAction(nameof(Index));
    }

    // ── Delete Note ────────────────────────────────────────────────────────

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Delete(int id)
    {
        await _noteService.DeleteNoteAsync(id, GetUserId());
        return RedirectToAction(nameof(Index));
    }
}
