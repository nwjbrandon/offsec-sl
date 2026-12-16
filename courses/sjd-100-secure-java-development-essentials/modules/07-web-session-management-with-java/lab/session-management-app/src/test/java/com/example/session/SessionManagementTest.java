package com.example.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.logout;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * The lab's success conditions, as tests. Each one FAILS on the shipped
 * vulnerable {@link SecurityConfig} and PASSES once you apply the fix from
 * {@code answers/solution/SecurityConfig.java} (and the absolute-timeout and
 * timeout changes).
 *
 * <p>Run with:  {@code mvn test}</p>
 */
@SpringBootTest
@AutoConfigureMockMvc
class SessionManagementTest {

    @Autowired
    private MockMvc mockMvc;

    /**
     * CWE-384: the session id MUST change when a user authenticates. We log in
     * carrying a known pre-login session and assert the id afterwards differs.
     * Vulnerable (sessionFixation().none()): id is unchanged -> FAIL.
     * Fixed (changeSessionId()): id is rotated -> PASS.
     */
    @Test
    void sessionIdChangesOnLogin() throws Exception {
        MockHttpSession preLogin = new MockHttpSession();
        String idBefore = preLogin.getId();

        MvcResult result = mockMvc.perform(formLogin("/login")
                        .user("alice").password("password")
                        .session(preLogin))
                .andReturn();

        HttpSession postLogin = result.getRequest().getSession(false);
        assertThat(postLogin).as("a session should exist after login").isNotNull();
        assertThat(postLogin.getId())
                .as("session id must be rotated at login (CWE-384)")
                .isNotEqualTo(idBefore);
    }

    /**
     * CWE-613: logout MUST invalidate the server-side session.
     * Vulnerable (invalidateHttpSession(false)): session stays valid -> FAIL.
     * Fixed (invalidateHttpSession(true)): session is invalidated -> PASS.
     */
    @Test
    void logoutInvalidatesSession() throws Exception {
        MvcResult login = mockMvc.perform(formLogin("/login")
                        .user("alice").password("password"))
                .andReturn();
        MockHttpSession session =
                (MockHttpSession) login.getRequest().getSession(false);
        assertThat(session).isNotNull();

        mockMvc.perform(logout("/logout").session(session));

        assertThat(session.isInvalid())
                .as("logout must invalidate the HttpSession (CWE-613)")
                .isTrue();
    }

    /**
     * CWE-352: a state-changing POST without a CSRF token MUST be rejected.
     * Vulnerable (csrf.disable()): request succeeds (not 403) -> FAIL.
     * Fixed (CSRF on by default): request is forbidden -> PASS.
     */
    @Test
    void stateChangingPostRequiresCsrfToken() throws Exception {
        mockMvc.perform(post("/account/email")
                        .param("email", "attacker@evil.example")
                        .with(user("alice").roles("USER")))
                // NOTE: deliberately NO .with(csrf())
                .andExpect(result -> assertThat(result.getResponse().getStatus())
                        .as("tokenless POST must be forbidden (CWE-352)")
                        .isEqualTo(403));
    }

    /**
     * Sanity check: with a valid token the same POST is accepted once the fix
     * is in place (and is simply accepted while CSRF is disabled too, so this
     * test passes in both states - it guards against over-correcting).
     */
    @Test
    void stateChangingPostWithTokenIsAccepted() throws Exception {
        mockMvc.perform(post("/account/email")
                        .param("email", "alice@lab.example")
                        .with(user("alice").roles("USER"))
                        .with(csrf()))
                .andExpect(result -> assertThat(result.getResponse().getStatus())
                        .as("valid request must not be blocked")
                        .isLessThan(400));
    }
}
