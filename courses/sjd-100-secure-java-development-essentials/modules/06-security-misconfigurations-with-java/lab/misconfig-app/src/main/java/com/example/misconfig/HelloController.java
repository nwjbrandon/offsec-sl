package com.example.misconfig;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * The tiny "business" API. The controller code itself is fine -- this module is
 * about the CONFIGURATION around it, not the code.
 *
 *   GET /api/hello  -> a normal response (use it to inspect response headers)
 *   GET /api/boom   -> throws on purpose, so you can see what the ERROR handler
 *                      leaks (stack trace / exception / message) as configured.
 */
@RestController
public class HelloController {

    // Injected from the app.api-key property. As shipped that property holds a
    // hardcoded secret in application.properties (Exercise 6); the hardened
    // config injects it from the APP_API_KEY environment variable instead.
    // We never log or return the key -- it is here only to demonstrate how an
    // exposed /actuator/env would leak whatever value this property holds.
    private final String apiKey;

    public HelloController(@Value("${app.api-key:}") String apiKey) {
        this.apiKey = apiKey;
    }

    @GetMapping("/api/hello")
    public Map<String, Object> hello() {
        return Map.of(
                "message", "hello from the SJD-100 misconfig lab",
                "apiKeyConfigured", !apiKey.isBlank()
        );
    }

    @GetMapping("/api/boom")
    public Map<String, Object> boom() {
        // Deliberately fails so you can observe the error response. In a real
        // app a stack trace returned here is reconnaissance for an attacker.
        throw new IllegalStateException(
                "simulated internal failure while reading record #42");
    }
}
