package com.example.jdbcsec;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * SOLUTION for Exercises 2 and 3.
 *
 * <ul>
 *   <li>{@code searchByName} binds the whole LIKE pattern as a parameter, so a
 *       UNION payload is just literal search text (and an apostrophe in a real
 *       name works too).</li>
 *   <li>{@code searchSorted} cannot bind the sort column -- a SQL identifier is
 *       not a value -- so it maps the caller's choice through an ALLOWLIST to a
 *       known-good column name, falling back to a safe default. Only trusted
 *       constant strings are ever concatenated into the SQL.</li>
 * </ul>
 */
public class ProductDao {

    private final Connection conn;

    // Allowlist: map the caller's label to a known-good, trusted column name.
    // Values are hard-coded constants, never user input.
    private static final Map<String, String> ALLOWED_SORT = Map.of(
            "name", "name",
            "price", "price_cents",
            "price_cents", "price_cents");
    private static final String DEFAULT_SORT = "name";

    public ProductDao(Connection conn) {
        this.conn = conn;
    }

    public List<Product> searchByName(String term) throws SQLException {
        String sql = "SELECT id, name, price_cents FROM products "
                + "WHERE name LIKE ? ORDER BY name";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, "%" + term + "%");   // the wildcards are data, bound safely
            return read(ps);
        }
    }

    public List<Product> searchSorted(String term, String sortColumn) throws SQLException {
        // Resolve the identifier through the allowlist. Anything unrecognised
        // (including an injection attempt) becomes the safe default.
        String column = ALLOWED_SORT.getOrDefault(sortColumn, DEFAULT_SORT);
        String sql = "SELECT id, name, price_cents FROM products "
                + "WHERE name LIKE ? ORDER BY " + column;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, "%" + term + "%");
            return read(ps);
        }
    }

    private static List<Product> read(PreparedStatement ps) throws SQLException {
        List<Product> out = new ArrayList<>();
        try (ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getInt("price_cents")));
            }
        }
        return out;
    }
}
