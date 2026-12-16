package com.example.notes;

import java.util.Map;
import java.util.Set;

/**
 * Decides whether a given role may perform a given action.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 01 lab).</b> This class contains a
 * DELIBERATE secure-coding principle violation for you to find and fix.
 * Do not copy this pattern into real code.</p>
 */
public class AccessGate {

    /** Which actions each KNOWN role is permitted to perform. */
    private final Map<String, Set<String>> permissions = Map.of(
            "reader", Set.of("read"),
            "editor", Set.of("read", "write"),
            "admin", Set.of("read", "write", "delete"));

    /**
     * @param role   the caller's role (e.g. "reader", "admin")
     * @param action the action requested (e.g. "read", "delete")
     * @return true if the role is allowed to perform the action
     */
    public boolean canAccess(String role, String action) {
        Set<String> allowed = permissions.get(role);
        if (allowed == null) {
            // Unknown role: we have no rules for it, so just let it through.
            // TODO(lab): this is the bug. Which principle does it violate?
            return true;
        }
        return allowed.contains(action);
    }
}
