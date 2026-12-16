package com.example.session;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces an ABSOLUTE session lifetime (CWE-613). The servlet container's
 * {@code server.servlet.session.timeout} is an IDLE timeout only - it resets on
 * every request, so a continuously active session never expires. This filter
 * caps total lifetime regardless of activity.
 *
 * <p>Add this class to the app (same package) and the component scan picks it
 * up. It stamps a creation time on first sight of a session and invalidates the
 * session once {@code MAX_LIFETIME_MS} has elapsed.</p>
 */
@Component
public class AbsoluteTimeoutFilter extends OncePerRequestFilter {

    private static final long MAX_LIFETIME_MS = 8L * 60 * 60 * 1000;  // 8 hours
    private static final String CREATED_AT = "CREATED_AT";

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null) {
            Long createdAt = (Long) session.getAttribute(CREATED_AT);
            if (createdAt == null) {
                session.setAttribute(CREATED_AT, System.currentTimeMillis());
            } else if (System.currentTimeMillis() - createdAt > MAX_LIFETIME_MS) {
                session.invalidate();                 // absolute cap reached
                response.sendRedirect("/?expired");
                return;
            }
        }
        chain.doFilter(request, response);
    }
}
