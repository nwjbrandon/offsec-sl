package com.example.cookies;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * A stand-in for real server-side session state. The secure fix keeps the
 * user's profile HERE, keyed by an opaque session id, instead of shipping it
 * to the browser inside a cookie.
 *
 * <p>This is deliberately minimal: a map in memory. Real session storage
 * (a database, Redis, or the servlet {@code HttpSession}) is Module 07's
 * subject. All this module needs is somewhere other than the cookie to put
 * data, to prove the point that sensitive values do not belong in cookies.</p>
 */
@Component
public class ProfileStore {

    private final Map<String, String> profilesBySession = new ConcurrentHashMap<>();

    /** Associate a profile string with an opaque session id. */
    public void put(String sessionId, String profile) {
        profilesBySession.put(sessionId, profile);
    }

    /** Look a profile up by session id (null if unknown). */
    public String get(String sessionId) {
        return profilesBySession.get(sessionId);
    }
}
