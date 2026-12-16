package com.example.vulnnotes;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.*;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * SJD-100 Module 09 capstone - security audit suite.
 *
 * Each test asserts the SECURE behaviour, so every test below FAILS on the
 * shipped (vulnerable) code and turns GREEN as you fix the matching flaw.
 * Do NOT edit the assertions - they are the specification.
 *
 * Requires the local Docker database to be up (`docker compose up -d`); the
 * app context starts a real server (RANDOM_PORT) and talks to PostgreSQL.
 *
 * Session fixation, weak logout, the cookie Secure flag, SameSite and the
 * wildcard CORS rule are checked by curl/probe.sh instead - over plain HTTP a
 * JUnit client cannot observe them reliably. See lab/README.md for why.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityAuditTests {

    @Autowired
    TestRestTemplate rest;

    private HttpHeaders form() {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        return h;
    }

    // --- F8 / Module 08: SQL injection authentication bypass -----------------
    @Test
    void sqlInjectionAuthBypassIsBlocked() {
        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("username", "admin' --");
        body.add("password", "not-the-password");
        ResponseEntity<String> r = rest.postForEntity("/login",
                new HttpEntity<>(body, form()), String.class);
        // Vulnerable code logs in as admin (200); the fix rejects it.
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    // --- F2 / Module 02: internal error text must not reach the client -------
    @Test
    void sqlErrorIsNotLeakedToClient() {
        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("username", "x'");          // breaks the concatenated SQL
        body.add("password", "y");
        ResponseEntity<String> r = rest.postForEntity("/login",
                new HttpEntity<>(body, form()), String.class);
        String b = r.getBody() == null ? "" : r.getBody();
        // Vulnerable code returns the raw PostgreSQL "ERROR: ..." message.
        assertThat(b).doesNotContain("ERROR");
        assertThat(b).doesNotContain("org.postgresql");
    }

    // --- F3 / Module 03: oversized / malformed input must be rejected --------
    @Test
    void oversizedNoteIsRejected() {
        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("title", "x".repeat(500));   // over the 120-char limit the fix adds
        body.add("body", "ok");
        ResponseEntity<String> r = rest.postForEntity("/notes",
                new HttpEntity<>(body, form()), String.class);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    // --- F4 / Module 04: stored note body must be HTML-encoded on output -----
    @Test
    void storedNoteBodyIsHtmlEncoded() {
        String marker = "cap" + UUID.randomUUID().toString().substring(0, 8);
        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("title", "xss-test");
        body.add("body", "<script>" + marker + "</script>");
        rest.postForEntity("/notes", new HttpEntity<>(body, form()), String.class);

        String page = rest.getForObject("/notes", String.class);
        // Fixed: the payload is escaped. Vulnerable (th:utext): raw tag present.
        assertThat(page).contains("&lt;script&gt;" + marker);
        assertThat(page).doesNotContain("<script>" + marker);
    }

    // --- F4 / Module 05: session cookie must carry HttpOnly ------------------
    @Test
    void sessionCookieIsHttpOnly() {
        ResponseEntity<String> r = rest.getForEntity("/notes", String.class);
        List<String> cookies = r.getHeaders().get(HttpHeaders.SET_COOKIE);
        assertThat(cookies).isNotNull();
        String jsession = cookies.stream()
                .filter(c -> c.startsWith("JSESSIONID"))
                .findFirst().orElse("");
        assertThat(jsession.toLowerCase()).contains("httponly");
    }

    // --- F6 / Module 06: actuator /env must not be exposed -------------------
    @Test
    void actuatorEnvIsNotExposed() {
        ResponseEntity<String> r = rest.getForEntity("/actuator/env", String.class);
        // Vulnerable: 200 and leaks config values. Fixed: not exposed -> 404.
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }
}
