package com.example.cookies;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INSECURE BY DESIGN. This controller "logs a user in" and sets two cookies
 * the wrong way, using the raw Jakarta Servlet {@link Cookie} API. Your job
 * (see ../../README.md) is to rewrite {@link #login} so the Set-Cookie
 * headers carry the right protections, which makes {@code SetCookieHeaderTest}
 * pass. The worked fix is in ../../answers/.
 *
 * <p>Three deliberate flaws:</p>
 * <ol>
 *   <li><b>Session cookie is unprotected.</b> No {@code HttpOnly} (CWE-1004),
 *       no {@code Secure} (CWE-614), and the Servlet {@code Cookie} API has no
 *       way to set {@code SameSite} at all (CWE-1275).</li>
 *   <li><b>Sensitive data in a cookie.</b> The {@code profile} cookie carries
 *       the user's email and role in cleartext, visible to JavaScript and to
 *       anyone who can read the request.</li>
 *   <li><b>No lifetime bound or prefix scoping.</b> No {@code Max-Age}, and the
 *       name is a plain {@code SID} rather than a {@code __Host-} prefixed,
 *       host-scoped cookie.</li>
 * </ol>
 */
@RestController
public class SessionController {

    private final ProfileStore profiles;

    public SessionController(ProfileStore profiles) {
        this.profiles = profiles; // the secure fix will use this; the vulnerable code does not
    }

    @PostMapping("/login")
    public ResponseEntity<String> login(@RequestParam String username,
                                        HttpServletResponse response) {

        // A (predictable, but that is not today's topic) session identifier.
        String sessionId = "sess-" + Integer.toHexString(username.hashCode());

        // FLAW 1: session cookie with no HttpOnly, no Secure, and -- because the
        // Servlet Cookie API cannot express it -- no SameSite.
        Cookie session = new Cookie("SID", sessionId);
        session.setPath("/");
        response.addCookie(session);

        // FLAW 2: sensitive data placed straight into a cookie, in cleartext.
        Cookie profile = new Cookie("profile", "email=" + username + "@example.com;role=admin");
        profile.setPath("/");
        response.addCookie(profile);

        return ResponseEntity.ok("logged in as " + username);
    }
}
