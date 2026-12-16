package com.example.inputval;

import java.util.List;

/**
 * Thrown when input fails validation. Throwing (rather than returning a
 * permissive default) makes rejection the <b>fail-closed</b> path: an invalid
 * value never reaches the business logic.
 *
 * <p>Carries only a safe, generic message plus the list of field-level reasons;
 * it deliberately does NOT echo the raw offending input back (Module 02: do not
 * leak internals or untrusted data in error output).</p>
 */
public class InvalidInputException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final List<String> reasons;

    public InvalidInputException(String message) {
        super(message);
        this.reasons = List.of(message);
    }

    public InvalidInputException(String message, List<String> reasons) {
        super(message);
        this.reasons = List.copyOf(reasons);
    }

    /** @return the individual validation failure reasons (field-level messages). */
    public List<String> reasons() {
        return reasons;
    }
}
