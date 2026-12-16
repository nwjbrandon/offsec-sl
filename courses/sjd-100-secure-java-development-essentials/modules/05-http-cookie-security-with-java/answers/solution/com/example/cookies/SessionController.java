package com.example.cookies;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * SECURE VERSION (worked solution for SJD-100 Module 05).
 *
 * <p>Copy this over
 * {@code lab/cookie-security-app/src/main/java/com/example/cookies/SessionController.java}
 * to make {@code SetCookieHeaderTest} pass.</p>
 *
 * <p>What changed versus the vulnerable code:</p>
 * <ul>
 *   <li>Uses Spring's {@link ResponseCookie} instead of the Servlet
 *       {@code Cookie} API, because it can express {@code SameSite}.</li>
 *   <li>Session cookie is {@code HttpOnly} (CWE-1004), {@code Secure}
 *       (CWE-614) and {@code SameSite=Lax} (CWE-1275), with a bounded
 *       {@code Max-Age}.</li>
 *   <li>Name uses the {@code __Host-} prefix, which forces host-only,
 *       HTTPS-only, path-{@code /} scoping (no {@code Domain}).</li>
 *   <li>The session id is an opaque, unguessable random token.</li>
 *   <li>The profile (email/role) is kept server-side in {@link ProfileStore},
 *       NOT in a cookie.</li>
 * </ul>
 */
@RestController
public class SessionController {

    private static final SecureRandom RNG = new SecureRandom();

    private final ProfileStore profiles;

    public SessionController(ProfileStore profiles) {
        this.profiles = profiles;
    }

    @PostMapping("/login")
    public ResponseEntity<String> login(@RequestParam String username) {

        // Opaque, unguessable session id -- the ONLY thing that goes to the browser.
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        String sessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);

        // Sensitive data stays on the server, keyed by the session id.
        profiles.put(sessionId, "email=" + username + "@example.com;role=admin");

        // One hardened, host-scoped session cookie.
        ResponseCookie session = ResponseCookie.from("__Host-SID", sessionId)
                .httpOnly(true)              // not readable by JavaScript (CWE-1004)
                .secure(true)                // HTTPS only (CWE-614); required by __Host-
                .sameSite("Lax")             // not sent on cross-site requests (CWE-1275)
                .path("/")                   // required by __Host-
                // no .domain(...)           // __Host- forbids Domain -> host-only cookie
                .maxAge(Duration.ofMinutes(30))
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, session.toString())
                .body("logged in as " + username);
    }
}
