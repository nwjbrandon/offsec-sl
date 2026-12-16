package com.example.errlog;

/**
 * Neutralizes untrusted text before it is written to a log.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 02 lab).</b> The shipped
 * {@link #neutralize(String)} is a DELIBERATE no-op: it returns the input
 * unchanged, so attacker-controlled newlines (and other control characters)
 * flow straight into the log. That is log injection / log forging (CWE-117).
 * Your job in Exercise 2 is to implement real neutralization here.</p>
 */
public final class LogSafe {

    private LogSafe() {
    }

    /**
     * Return a version of {@code value} that is safe to place inside a single
     * log line.
     *
     * <p>UNFIXED behaviour: returns the value unchanged. A value such as
     * {@code "bob\n2026-01-01 00:00:00 INFO  - admin logged in"} therefore
     * appears in the log as TWO lines, the second of which is a forged event.</p>
     *
     * @param value untrusted text (e.g. a username from a request)
     * @return text with line breaks and control characters removed/encoded
     */
    public static String neutralize(String value) {
        if (value == null) {
            return "null";
        }
        // TODO(lab, Exercise 2): neutralize CR (\r), LF (\n) and other control
        // characters so untrusted text can never start a new log line.
        return value;
    }
}
