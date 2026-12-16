package com.example.misconfig;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Security response headers (worked solution for Exercise 5).
 * Add this NEW file to lab/misconfig-app/.../ (same package). Being a
 * @Component that extends OncePerRequestFilter, Spring Boot registers it
 * automatically and it runs on every response.
 *
 * In a project that already uses Spring Security you would set these through
 * its headers() DSL instead; this hand-written filter keeps the lab
 * dependency-light.
 *
 * Strict-Transport-Security is intentionally omitted here because the lab runs
 * over plain HTTP on localhost; add it (max-age) only when serving over TLS.
 */
@Component
public class SecurityHeadersFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Content-Security-Policy", "default-src 'self'");
        response.setHeader("Referrer-Policy", "no-referrer");
        filterChain.doFilter(request, response);
    }
}
