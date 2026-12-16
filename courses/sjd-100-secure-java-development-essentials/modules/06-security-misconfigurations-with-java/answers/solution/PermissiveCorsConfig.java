package com.example.misconfig;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * HARDENED CORS policy (worked solution for Exercise 4).
 * Replace lab/misconfig-app/.../PermissiveCorsConfig.java with this.
 *
 * The wildcard origin pattern is gone. We allowlist the EXACT origin we serve
 * and only the methods we use. A preflight from any other origin now gets no
 * Access-Control-Allow-Origin header (Spring returns 403), so untrusted sites
 * can no longer read responses from this API.
 */
@Configuration
public class PermissiveCorsConfig implements WebMvcConfigurer {

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/api/**")
                .allowedOrigins("http://localhost:8080")  // explicit allowlist
                .allowedMethods("GET", "POST")
                .allowedHeaders("Content-Type")
                .allowCredentials(true);
    }
}
