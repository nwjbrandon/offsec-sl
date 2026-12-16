package com.example.misconfig;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Configuration-hardening tests.
 *
 * As shipped (misconfigured) these FAIL. After you apply the hardening in the
 * lab exercises they PASS. The sanity test (health still UP) passes throughout,
 * proving the hardening does not break core functionality.
 *
 * These run via MockMvc (no port bound, no browser). Three checks need a REAL
 * running server and are done with curl in the lab README instead:
 *   - the Server response banner           (set by Tomcat, not visible here)
 *   - /actuator/heapdump returning 404      (avoid generating a real dump in a test)
 *   - the full stack trace in an error body (MockMvc re-throws instead of rendering /error)
 */
@SpringBootTest
@AutoConfigureMockMvc
class HardeningTests {

    @Autowired
    MockMvc mvc;

    // --- Exercise 2: Actuator must expose only health -----------------------

    @Test
    void actuatorEnvIsNotExposed() throws Exception {
        // /actuator/env leaks every property (incl. secrets). Must be 404.
        mvc.perform(get("/actuator/env")).andExpect(status().isNotFound());
    }

    @Test
    void actuatorBeansIsNotExposed() throws Exception {
        mvc.perform(get("/actuator/beans")).andExpect(status().isNotFound());
    }

    @Test
    void healthIsStillUp() throws Exception {
        // Sanity: monitoring keeps working after hardening (passes throughout).
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    // --- Exercise 4: CORS must be an allowlist, not a wildcard --------------

    @Test
    void corsRejectsUntrustedOrigin() throws Exception {
        // A preflight from an untrusted origin must NOT be answered with that
        // origin reflected back in Access-Control-Allow-Origin.
        mvc.perform(options("/api/hello")
                        .header("Origin", "http://evil.example")
                        .header("Access-Control-Request-Method", "GET"))
           .andExpect(header().string("Access-Control-Allow-Origin",
                        not("http://evil.example")));
    }

    // --- Exercise 5: Security response headers must be present --------------

    @Test
    void securityHeadersArePresent() throws Exception {
        mvc.perform(get("/api/hello"))
           .andExpect(status().isOk())
           .andExpect(header().string("X-Content-Type-Options", "nosniff"))
           .andExpect(header().string("X-Frame-Options", "DENY"))
           .andExpect(header().string("Referrer-Policy", "no-referrer"))
           .andExpect(header().string("Content-Security-Policy", "default-src 'self'"));
    }
}
