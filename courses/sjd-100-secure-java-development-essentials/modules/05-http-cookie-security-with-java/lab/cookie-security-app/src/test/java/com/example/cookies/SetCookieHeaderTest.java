package com.example.cookies;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The lab's success condition: these tests assert the CONTENTS of the
 * {@code Set-Cookie} headers that {@code POST /login} returns. They FAIL
 * against the shipped (vulnerable) {@link SessionController} and pass once you
 * harden it. No real TLS is needed -- the {@code Secure} attribute is just a
 * token in the header string, and that is what we check here. (To watch a
 * browser actually ENFORCE Secure/__Host-, you need HTTPS; see the lab README.)
 */
@WebMvcTest(SessionController.class)
@Import(ProfileStore.class)
class SetCookieHeaderTest {

    @Autowired
    private MockMvc mvc;

    /** All Set-Cookie headers from a login response. */
    private List<String> login() throws Exception {
        return mvc.perform(post("/login").param("username", "alice"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeaders(HttpHeaders.SET_COOKIE);
    }

    /** The one Set-Cookie line that carries the session id (name contains "SID="). */
    private static String sessionCookie(List<String> headers) {
        return headers.stream()
                .filter(h -> h.contains("SID="))
                .findFirst()
                .orElse("");
    }

    @Test
    void sessionCookieIsHttpOnlySecureAndSameSite() throws Exception {
        String session = sessionCookie(login());
        assertThat(session).as("a session cookie must be sent").isNotEmpty();
        assertThat(session).as("session cookie must be HttpOnly (CWE-1004)").contains("HttpOnly");
        assertThat(session).as("session cookie must be Secure (CWE-614)").contains("Secure");
        assertThat(session)
                .as("session cookie must set SameSite=Lax or Strict (CWE-1275)")
                .containsAnyOf("SameSite=Lax", "SameSite=Strict");
    }

    @Test
    void sessionCookieUsesHostPrefixAndCorrectScoping() throws Exception {
        List<String> headers = login();
        // __Host- cookies MUST be Secure, Path=/, and have NO Domain attribute.
        assertThat(headers)
                .as("session cookie should use the __Host- prefix")
                .anyMatch(h -> h.startsWith("__Host-"));
        String session = sessionCookie(headers);
        assertThat(session).as("__Host- cookie must be scoped to Path=/").contains("Path=/");
        assertThat(session).as("__Host- cookie must NOT set a Domain").doesNotContain("Domain=");
    }

    @Test
    void sessionCookieHasBoundedLifetime() throws Exception {
        String session = sessionCookie(login());
        assertThat(session).as("session cookie should set a Max-Age").contains("Max-Age=");
    }

    @Test
    void noSensitiveDataIsSentInAnyCookie() throws Exception {
        List<String> headers = login();
        assertThat(headers)
                .as("no cookie may carry the user's email/role in cleartext")
                .noneMatch(h -> h.contains("@example.com") || h.contains("role="));
    }
}
