package com.example.errlog;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link AuthService} logging.
 *
 * <p>{@code logsTheSecurityEvent} already passes. The other two FAIL against
 * the shipped (vulnerable) code and are your success condition:</p>
 * <ul>
 *   <li>{@code doesNotLogPassword} (Exercise 1, CWE-532) -- fix by removing the
 *       password from the log statement in {@link AuthService}.</li>
 *   <li>{@code neutralizesLogInjection} (Exercise 2, CWE-117) -- fix by routing
 *       the untrusted username through {@link LogSafe#neutralize(String)} AND
 *       implementing real neutralization there.</li>
 * </ul>
 */
class AuthServiceLoggingTest {

    private static final String PASSWORD = "correct-horse-battery-staple";

    @Test
    void logsTheSecurityEvent() {
        LogCapture cap = LogCapture.on(AuthService.class);
        try {
            new AuthService().authenticate("alice", PASSWORD);
            // We DO want a record that an authentication event happened.
            assertTrue(cap.anyMessageContains("alice"),
                    "the security event should name the user account");
        } finally {
            cap.detach();
        }
    }

    @Test
    void doesNotLogPassword() {
        LogCapture cap = LogCapture.on(AuthService.class);
        try {
            new AuthService().authenticate("alice", PASSWORD);
            assertFalse(cap.anyMessageContains(PASSWORD),
                    "the password must never reach the log (CWE-532)");
        } finally {
            cap.detach();
        }
    }

    @Test
    void neutralizesLogInjection() {
        // Username carries a newline + a forged "success" line.
        String evil = "attacker\nINFO  - Authentication SUCCEEDED for user 'admin'";

        LogCapture cap = LogCapture.on(AuthService.class);
        try {
            new AuthService().authenticate(evil, "whatever");
            assertFalse(cap.anyMessageHasLineBreak(),
                    "untrusted input must not introduce line breaks into a log line (CWE-117)");
        } finally {
            cap.detach();
        }
    }
}
