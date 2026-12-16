package com.example.session;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Minimal endpoints that let you observe the session lifecycle with curl.
 *
 * <ul>
 *   <li>{@code GET /}        - creates/returns the current session id
 *       (anonymous on first visit). Used to obtain the "planted" id in the
 *       fixation walkthrough.</li>
 *   <li>{@code GET /whoami}  - reports the current session id and whether you
 *       are authenticated. Compare the id before and after login.</li>
 *   <li>{@code POST /account/email} - a state-changing action used to
 *       demonstrate CSRF: with protection on it needs a valid token.</li>
 * </ul>
 */
@RestController
public class SessionController {

    @GetMapping("/")
    @ResponseBody
    public Map<String, Object> home(HttpServletRequest request) {
        HttpSession session = request.getSession(true);   // create an id up front
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "session-management-app");
        body.put("sessionId", session.getId());
        return body;
    }

    @GetMapping("/whoami")
    @ResponseBody
    public Map<String, Object> whoami(HttpServletRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        HttpSession session = request.getSession(false);
        body.put("sessionId", session == null ? null : session.getId());
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        boolean authenticated = auth != null && auth.isAuthenticated()
                && !"anonymousUser".equals(auth.getPrincipal());
        body.put("authenticated", authenticated);
        body.put("user", authenticated ? auth.getName() : null);
        return body;
    }

    /** State-changing action; the target of the CSRF walkthrough. */
    @PostMapping("/account/email")
    @ResponseBody
    public Map<String, Object> changeEmail(@RequestParam String email) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "email updated");
        body.put("email", email);
        return body;
    }
}
