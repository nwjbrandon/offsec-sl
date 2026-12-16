package com.example.inputval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

import org.junit.jupiter.api.Test;

/**
 * Exercise 3 tests for {@link RegistrationService} (format/length/range, CWE-20).
 *
 * <p>{@code acceptsValidRegistration} already passes. The rejection tests FAIL
 * against the shipped code because {@link RegistrationRequest} carries NO Bean
 * Validation constraints, so the validator finds nothing and malformed input is
 * accepted. Add the Jakarta Validation annotations to the DTO fields so the
 * service (which already runs the validator) rejects these inputs with
 * {@link InvalidInputException}.</p>
 */
class RegistrationServiceTest {

    private final RegistrationService service = new RegistrationService();

    @Test
    void acceptsValidRegistration() {
        RegistrationRequest req = new RegistrationRequest("alice_01", "alice@example.com", 30);
        assertDoesNotThrow(() -> service.register(req));
        assertEquals(1, service.registeredCount());
    }

    @Test
    void rejectsBlankUsername() {
        RegistrationRequest req = new RegistrationRequest("", "alice@example.com", 30);
        assertThrows(InvalidInputException.class, () -> service.register(req));
    }

    @Test
    void rejectsBadUsernameFormatAndLength() {
        // Illegal characters (allowlist is [a-z0-9_]) and over-long values.
        assertThrows(InvalidInputException.class,
                () -> service.register(new RegistrationRequest("Alice Smith!", "a@b.com", 30)));
        assertThrows(InvalidInputException.class,
                () -> service.register(new RegistrationRequest("x".repeat(500), "a@b.com", 30)));
    }

    @Test
    void rejectsMalformedEmail() {
        RegistrationRequest req = new RegistrationRequest("bob_99", "not-an-email", 30);
        assertThrows(InvalidInputException.class, () -> service.register(req));
    }

    @Test
    void rejectsOutOfRangeAge() {
        assertThrows(InvalidInputException.class,
                () -> service.register(new RegistrationRequest("carol_7", "c@ex.com", 5)));
        assertThrows(InvalidInputException.class,
                () -> service.register(new RegistrationRequest("dave_7", "d@ex.com", 999)));
    }
}
