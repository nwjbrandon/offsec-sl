package com.example.inputval;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Registers accounts. Backs the {@code POST /register} endpoint.
 *
 * <p>This service ALWAYS runs the Jakarta Bean Validation engine over the
 * incoming {@link RegistrationRequest}. On the shipped code the DTO has no
 * constraints, so the validator finds nothing and every request is accepted
 * (the Exercise 3 vulnerability). Once you annotate the DTO fields, the same
 * code path starts rejecting malformed input &mdash; no change is needed here.</p>
 *
 * <p>A second, hand-written check demonstrates <b>semantic</b> validation
 * (a business rule the annotations cannot express): a username may not already
 * be registered.</p>
 */
public class RegistrationService {

    private final Validator validator;
    private final List<String> registeredUsernames = new ArrayList<>();

    public RegistrationService() {
        // One ValidatorFactory per app; the Validator it produces is thread-safe.
        ValidatorFactory factory = Validation.buildDefaultValidatorFactory();
        this.validator = factory.getValidator();
    }

    /**
     * Validate and register an account.
     *
     * @param req the request DTO (UNTRUSTED input)
     * @throws InvalidInputException if the input fails syntactic or semantic checks
     */
    public void register(RegistrationRequest req) {
        if (req == null) {
            throw new InvalidInputException("Missing request body");
        }

        // SYNTACTIC validation: type/length/format/range, declared on the DTO.
        Set<ConstraintViolation<RegistrationRequest>> violations = validator.validate(req);
        if (!violations.isEmpty()) {
            List<String> reasons = new ArrayList<>();
            for (ConstraintViolation<RegistrationRequest> v : violations) {
                reasons.add(v.getPropertyPath() + " " + v.getMessage());
            }
            // Fail closed: reject before the value enters our trusted state.
            throw new InvalidInputException("Invalid registration", reasons);
        }

        // SEMANTIC validation: a business rule the annotations cannot express.
        if (registeredUsernames.contains(req.getUsername())) {
            throw new InvalidInputException("Username already taken");
        }

        registeredUsernames.add(req.getUsername());
    }

    /** @return number of accounts registered so far (for the demo/tests). */
    public int registeredCount() {
        return registeredUsernames.size();
    }
}
