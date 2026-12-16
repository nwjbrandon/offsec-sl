package com.example.notes;

import java.util.Map;
import java.util.Set;

/**
 * SOLUTION version of AccessGate (SJD-100 Module 01).
 *
 * The only change from the vulnerable version is the unknown-role default:
 * it now FAILS CLOSED (deny) instead of failing open (allow). This restores
 * fail-safe defaults and least privilege. Copy over
 * src/main/java/com/example/notes/AccessGate.java to apply.
 */
public class AccessGate {

    private final Map<String, Set<String>> permissions = Map.of(
            "reader", Set.of("read"),
            "editor", Set.of("read", "write"),
            "admin", Set.of("read", "write", "delete"));

    public boolean canAccess(String role, String action) {
        Set<String> allowed = permissions.get(role);
        if (allowed == null) {
            return false; // unknown role ⇒ deny (fail closed)
        }
        return allowed.contains(action);
    }
}
