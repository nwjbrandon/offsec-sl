package com.example.vulnnotes;

import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

/**
 * The notes page (server-rendered with Thymeleaf).
 *
 * FLAW F3 - Module 03 (Input Validation): addNote takes a NoteForm with no
 *           constraints and no @Valid, so any title/body is written to the DB.
 * FLAW F8 - Module 08: the search box flows into NoteRepository.searchByTitle,
 *           which concatenates it into SQL.
 * (The output-encoding flaw F4 lives in templates/notes.html, not here.)
 *
 * For the lab the "logged-in user" is whoever is in the session; if none,
 * we fall back to alice so the page is usable without logging in first.
 */
@Controller
public class NotesController {

    private final NoteRepository notes;

    public NotesController(NoteRepository notes) {
        this.notes = notes;
    }

    private String currentUser(HttpSession session) {
        Object u = session.getAttribute("user");
        return u != null ? u.toString() : "alice";
    }

    @GetMapping("/notes")
    public String list(@RequestParam(required = false) String q,
                       HttpSession session, Model model) {
        String owner = currentUser(session);
        model.addAttribute("owner", owner);
        model.addAttribute("q", q);
        model.addAttribute("notes",
                (q == null || q.isBlank()) ? notes.findByOwner(owner)
                                           : notes.searchByTitle(owner, q));
        return "notes";
    }

    @PostMapping("/notes")
    public String addNote(@ModelAttribute NoteForm form, HttpSession session) {
        // F3: no validation at all - empty, oversized or malformed input passes.
        notes.add(currentUser(session), form.getTitle(), form.getBody());
        return "redirect:/notes";
    }
}
