package com.example.jdbcsec;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;

/**
 * Data-access object for the {@code users} table.
 *
 * <p><b>VULNERABLE AS SHIPPED (Exercise 1).</b> {@link #authenticate} builds the
 * SQL by concatenating the untrusted {@code username} and {@code password}
 * straight into the query text. That is SQL injection (CWE-89): the input can
 * change the <i>structure</i> of the query, not just supply data.</p>
 *
 * <p>Your job is to rewrite {@code authenticate} to use a
 * {@link java.sql.PreparedStatement} with bound parameters, so the login payload
 * is treated as a value, never as SQL. Do not change the method signature; the
 * tests in {@code UserDaoTest} are the specification.</p>
 */
public class UserDao {

    private final Connection conn;

    public UserDao(Connection conn) {
        this.conn = conn;
    }

    /**
     * Return the role of the user whose username and password match, or empty if
     * no row matches.
     *
     * <p>VULNERABLE: the credentials are concatenated into the SQL string. The
     * payload {@code username = "' OR '1'='1' --"} makes the WHERE clause always
     * true and logs the attacker in as the first user in the table.</p>
     */
    public Optional<String> authenticate(String username, String password) throws SQLException {
        String sql = "SELECT username, role FROM users "
                + "WHERE username = '" + username + "' "
                + "AND password = '" + password + "'";
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            if (rs.next()) {
                return Optional.of(rs.getString("role"));
            }
            return Optional.empty();
        }
    }
}
