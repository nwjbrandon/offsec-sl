package com.example.jdbcsec;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/**
 * SOLUTION for Exercise 1. {@code authenticate} now uses a PreparedStatement
 * with bound parameters. The credentials can only ever be VALUES; they can no
 * longer change the structure of the query, so the auth-bypass payload is just a
 * username that does not exist.
 *
 * <p>Copy this over lab/sqli-dao-app/src/main/java/com/example/jdbcsec/UserDao.java
 * (or apply the same change) to make UserDaoTest pass.</p>
 */
public class UserDao {

    private final Connection conn;

    public UserDao(Connection conn) {
        this.conn = conn;
    }

    public Optional<String> authenticate(String username, String password) throws SQLException {
        // The ? placeholders are bind variables. The driver sends the SQL and the
        // values separately; the values are never parsed as SQL.
        String sql = "SELECT username, role FROM users WHERE username = ? AND password = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            ps.setString(2, password);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(rs.getString("role")) : Optional.empty();
            }
        }
    }
}
