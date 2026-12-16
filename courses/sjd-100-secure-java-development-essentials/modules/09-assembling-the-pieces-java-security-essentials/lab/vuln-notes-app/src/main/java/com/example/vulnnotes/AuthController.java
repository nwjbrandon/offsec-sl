package com.example.vulnnotes;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Login / logout. Several flaw categories meet here.
 *
 * FLAW F8  - Module 08 (SQL Injection): login query is concatenated (CWE-89).
 *            Payload username = admin' --  logs in as admin with no password.
 * FLAW F7  - Module 07 (Session management): the session id is NOT rotated on
 *            login (session fixation, CWE-384), and /logout only removes an
 *            attribute instead of invalidating the session (weak logout, CWE-613).
 * FLAW F2  - Module 02 (Error handling / logging): the credentials are written
 *            to the log at INFO (CWE-532), and a failed query returns the raw
 *            exception text to the client (CWE-209).
 */
@RestController
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final JdbcTemplate jdbc;

    public AuthController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestParam String username,
                                   @RequestParam String password,
                                   HttpServletRequest request) {
        // F2: secret written to the log in cleartext.
        log.info("login attempt username={} password={}", username, password);

        // F8: credentials concatenated into the SQL text.
        String sql = "SELECT username, role FROM users "
                   + "WHERE username = '" + username + "' "
                   + "AND password = '" + password + "'";
        try {
            List<Map<String, Object>> rows = jdbc.queryForList(sql);
            if (rows.isEmpty()) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("bad credentials");
            }
            // F7: reuse the pre-login session id -> session fixation.
            HttpSession session = request.getSession(true);
            session.setAttribute("user", rows.get(0).get("username"));
            session.setAttribute("role", rows.get(0).get("role"));
            return ResponseEntity.ok(Map.of("user", rows.get(0).get("username")));
        } catch (Exception e) {
            // F2: raw internal error handed back to the caller.
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("query failed: " + e.getMessage());
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            // F7: attribute removed but the session (and its cookie) stays alive.
            session.removeAttribute("user");
            session.removeAttribute("role");
        }
        return ResponseEntity.ok("logged out");
    }
}
