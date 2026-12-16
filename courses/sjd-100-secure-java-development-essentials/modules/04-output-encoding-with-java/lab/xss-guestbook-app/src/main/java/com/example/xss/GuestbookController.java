package com.example.xss;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * STORED XSS sink (Exercises 5-6).
 *
 * A message is POSTed, stored, and later rendered for EVERY visitor by the
 * Thymeleaf template `templates/guestbook.html`. The vulnerability is in the
 * template, not here: it uses th:utext (UNescaped text), which writes stored
 * values as raw HTML. The fix is a one-word change in the template.
 */
@Controller
public class GuestbookController {

    private final GuestbookStore store;

    public GuestbookController(GuestbookStore store) {
        this.store = store;
    }

    @GetMapping("/guestbook")
    public String view(Model model) {
        model.addAttribute("messages", store.all());
        return "guestbook";
    }

    @PostMapping("/guestbook")
    public String add(@RequestParam(defaultValue = "") String message) {
        store.add(message);            // stored raw, on purpose (see GuestbookStore)
        return "redirect:/guestbook";
    }
}
