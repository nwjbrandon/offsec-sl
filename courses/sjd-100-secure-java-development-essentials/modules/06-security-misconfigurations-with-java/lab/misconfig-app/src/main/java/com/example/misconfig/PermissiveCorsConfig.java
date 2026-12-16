package com.example.misconfig;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * CORS policy -- shipped DANGEROUSLY PERMISSIVE (Exercise 4).
 *
 * allowedOriginPatterns("*") reflects WHATEVER Origin the request carries back
 * in Access-Control-Allow-Origin, and allowCredentials(true) then lets that
 * origin send cookies. Combined, any website a logged-in victim visits can make
 * credentialed calls to this API and read the responses (CWE-942).
 *
 * The fix (answers/solution/PermissiveCorsConfig.java) replaces the wildcard
 * with an explicit allowlist of trusted origins and only the methods used.
 */
@Configuration
public class PermissiveCorsConfig implements WebMvcConfigurer {

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        // VULNERABLE: wildcard origin pattern + credentials on every path.
        registry.addMapping("/**")
                .allowedOriginPatterns("*")
                .allowedMethods("*")
                .allowedHeaders("*")
                .allowCredentials(true);
    }
}
