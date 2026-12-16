package com.example.inputval;

/**
 * Data object (DTO) bound from the {@code POST /register} JSON body.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 03 lab, Exercise 3).</b> The fields below
 * carry NO Bean Validation constraints, so {@link RegistrationService} accepts
 * any value: an empty or 10 KB username, control characters, a malformed email,
 * and an absurd age (CWE-20, Improper Input Validation).</p>
 *
 * <p>Your fix is to ADD Jakarta Validation annotations to these fields (each an
 * allowlist). Suggested imports and constraints:</p>
 * <pre>
 *   import jakarta.validation.constraints.*;
 *
 *   &#64;NotBlank &#64;Size(min = 3, max = 20) &#64;Pattern(regexp = "[a-z0-9_]+")
 *   private String username;
 *
 *   &#64;NotBlank &#64;Email &#64;Size(max = 254)
 *   private String email;
 *
 *   &#64;Min(13) &#64;Max(120)
 *   private int age;
 * </pre>
 * <p>{@link RegistrationService} already runs the validator over this object, so
 * simply annotating the fields turns the checks on. Do not copy the unannotated
 * version into real code.</p>
 */
public class RegistrationRequest {

    // TODO(lab, Exercise 3): add @NotBlank @Size(min=3,max=20) @Pattern(regexp="[a-z0-9_]+")
    private String username;

    // TODO(lab, Exercise 3): add @NotBlank @Email @Size(max=254)
    private String email;

    // TODO(lab, Exercise 3): add @Min(13) @Max(120)
    private int age;

    public RegistrationRequest() {
        // no-arg constructor for JSON binding
    }

    public RegistrationRequest(String username, String email, int age) {
        this.username = username;
        this.email = email;
        this.age = age;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public int getAge() {
        return age;
    }

    public void setAge(int age) {
        this.age = age;
    }
}
