package com.example.errlog;

import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A tiny in-memory authentication check, used to demonstrate secure (and
 * insecure) SECURITY-EVENT logging.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 02 lab).</b> This class contains TWO
 * DELIBERATE logging violations for you to find and fix:</p>
 * <ol>
 *   <li>It logs the submitted password in cleartext (CWE-532, sensitive data
 *       in a log file).</li>
 *   <li>It logs the raw, untrusted username, enabling log injection /
 *       log forging (CWE-117).</li>
 * </ol>
 * <p>Do not copy this pattern into real code.</p>
 */
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    /** Pretend user store: username -> password. (A real app stores salted hashes.) */
    private final Map<String, String> users = Map.of(
            "alice", "correct-horse-battery-staple",
            "bob", "s3cr3t-pa55");

    /**
     * Check a username/password pair and log the security event.
     *
     * @param username the submitted username (UNTRUSTED input)
     * @param password the submitted password (SENSITIVE input)
     * @return true if the credentials match
     */
    public boolean authenticate(String username, String password) {
        // TODO(lab, Exercise 1 + Exercise 2): this log statement has two bugs.
        //   1. It records the password in cleartext            -> CWE-532
        //   2. It records the raw username (no neutralization)  -> CWE-117
        log.info("Login attempt for user '{}' with password '{}'", username, password);

        boolean ok = password != null && password.equals(users.get(username));
        if (ok) {
            log.info("Authentication SUCCEEDED for user '{}'", username);
        } else {
            log.warn("Authentication FAILED for user '{}'", username);
        }
        return ok;
    }
}
