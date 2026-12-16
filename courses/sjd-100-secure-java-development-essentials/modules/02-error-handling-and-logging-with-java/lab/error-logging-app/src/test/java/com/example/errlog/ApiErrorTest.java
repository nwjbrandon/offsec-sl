package com.example.errlog;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link ApiError} (Exercise 3, CWE-209).
 *
 * <p>All three assertions below FAIL against the shipped (vulnerable) code,
 * which returns the full stack trace to the caller. Fix {@link ApiError} to
 * fail securely: log the detail server-side, return a generic message plus a
 * reference id to the client.</p>
 */
class ApiErrorTest {

    /** An exception whose MESSAGE embeds a secret (a common real-world case). */
    private Exception failingCall() {
        return new IllegalStateException(
                "could not open jdbc:postgresql://db.internal:5432/app?password=hunter2");
    }

    @Test
    void clientMessageHidesInternals() {
        String client = new ApiError().toClientMessage(failingCall());

        assertFalse(client.contains("hunter2"),
                "a secret embedded in the exception must not reach the client (CWE-209)");
        assertFalse(client.contains("IllegalStateException"),
                "exception class names leak internals and must not reach the client");
        assertFalse(client.contains("jdbc:"),
                "connection details must not reach the client");
        assertFalse(client.contains("\tat ") || client.contains("at com.example"),
                "stack-trace frames must not reach the client");
    }

    @Test
    void clientMessageGivesAReference() {
        String client = new ApiError().toClientMessage(failingCall());
        assertTrue(client.toLowerCase().contains("reference"),
                "the client message should carry a reference id to quote in a support ticket");
    }

    @Test
    void fullDetailIsStillLoggedServerSide() {
        LogCapture cap = LogCapture.on(ApiError.class);
        try {
            new ApiError().toClientMessage(failingCall());
            assertTrue(cap.anyMessageContains("hunter2"),
                    "operators still need the real detail -- it must be logged server-side at ERROR");
        } finally {
            cap.detach();
        }
    }
}
