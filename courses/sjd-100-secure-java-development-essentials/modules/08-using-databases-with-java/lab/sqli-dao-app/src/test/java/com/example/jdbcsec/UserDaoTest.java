package com.example.jdbcsec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Specification for {@link UserDao}. Requires the local Docker database to be
 * running ({@code docker compose up -d}); the tests connect as the
 * least-privilege {@code app_user} role via {@link Db#open()}.
 *
 * <p>On the shipped (vulnerable) code {@code authBypassIsBlocked} FAILS. Your
 * fix (a PreparedStatement with bound parameters) must make it pass WITHOUT
 * breaking the two legitimate-login tests.</p>
 */
class UserDaoTest {

    private Connection conn;
    private UserDao dao;

    @BeforeEach
    void setUp() throws Exception {
        conn = Db.open();
        dao = new UserDao(conn);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (conn != null) {
            conn.close();
        }
    }

    @Test
    void legitimateLoginSucceeds() throws Exception {
        assertEquals(Optional.of("user"), dao.authenticate("alice", "alice-pw"));
    }

    @Test
    void wrongPasswordFails() throws Exception {
        assertEquals(Optional.empty(), dao.authenticate("alice", "not-the-password"));
    }

    @Test
    void authBypassIsBlocked() throws Exception {
        // Classic auth-bypass payload: close the username string, OR in a
        // always-true condition, comment out the password check. On the
        // VULNERABLE DAO this returns a role (login as the first user). A
        // parameterized DAO treats the whole thing as a literal username that
        // does not exist, so no row matches.
        assertEquals(Optional.empty(), dao.authenticate("' OR '1'='1' --", "anything"));
    }
}
