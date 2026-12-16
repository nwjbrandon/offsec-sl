package com.example.notes;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link AccessGate}.
 *
 * <p>{@code knownRolesBehave} already passes. {@code unknownRoleIsDenied}
 * FAILS against the shipped (vulnerable) code: that failure is the lab.
 * Refactor {@link AccessGate} to fail safe so this test turns green.</p>
 */
class AccessGateTest {

    @Test
    void knownRolesBehave() {
        AccessGate gate = new AccessGate();
        assertTrue(gate.canAccess("reader", "read"));
        assertFalse(gate.canAccess("reader", "delete"));
        assertTrue(gate.canAccess("admin", "delete"));
    }

    @Test
    void unknownRoleIsDenied() {
        AccessGate gate = new AccessGate();
        assertFalse(
                gate.canAccess("ghost", "delete"),
                "An unknown role must be denied by default (fail-safe defaults / least privilege).");
    }
}
