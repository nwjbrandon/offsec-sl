package com.example.vulnnotes;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * FLAW F6 - Module 06 (Security Misconfiguration): wildcard CORS.
 *
 * Every origin is allowed to make credentialed cross-origin calls to every
 * endpoint (CWE-942). Combined with the insecure cookie (F4) this lets any
 * website drive a logged-in user's session. The FIX removes this global rule
 * (the app serves its own pages, so it needs no cross-origin access at all) or
 * restricts it to a specific, trusted origin without allowCredentials+wildcard.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/**")
                .allowedOriginPatterns("*")
                .allowedMethods("*")
                .allowCredentials(true);
    }
}
