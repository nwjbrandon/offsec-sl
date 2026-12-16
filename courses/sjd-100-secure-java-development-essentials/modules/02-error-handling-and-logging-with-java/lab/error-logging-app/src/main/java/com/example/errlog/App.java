package com.example.errlog;

/**
 * Tiny console entry point so you can BUILD and RUN the app before you fix it.
 *
 * <p>Expected behaviour on the UNFIXED (vulnerable) code:</p>
 * <ul>
 *   <li>The login line prints the password in cleartext (CWE-532).</li>
 *   <li>A username carrying a newline produces a SECOND, forged-looking log
 *       line (CWE-117).</li>
 *   <li>The "client" error text contains a full stack trace and the secret
 *       embedded in the exception message (CWE-209).</li>
 * </ul>
 *
 * <p>Success in this lab is measured by the JUnit tests ({@code mvn test}),
 * not by this class. {@code App} just lets you watch the vulnerable behaviour
 * on the console before you start fixing.</p>
 */
public final class App {

    private App() {
    }

    public static void main(String[] args) {
        AuthService auth = new AuthService();

        // 1) Normal login. On the vulnerable code the password is logged.
        auth.authenticate("alice", "correct-horse-battery-staple");

        // 2) Log-injection attempt: the username carries a newline plus a
        //    forged "admin logged in" event. On the vulnerable code this shows
        //    up as what looks like a separate, legitimate log line.
        String evil = "attacker\n2026-12-16 00:00:00.000 INFO  [main] c.e.errlog.AuthService - "
                + "Authentication SUCCEEDED for user 'admin'";
        auth.authenticate(evil, "whatever");

        // 3) A failure whose exception message contains a secret. On the
        //    vulnerable code the full detail is handed back to the caller.
        ApiError api = new ApiError();
        try {
            throw new IllegalStateException(
                    "could not open jdbc:postgresql://db.internal:5432/app?password=hunter2");
        } catch (IllegalStateException e) {
            String clientText = api.toClientMessage(e);
            System.out.println("---- message returned to client ----");
            System.out.println(clientText);
        }
    }
}
