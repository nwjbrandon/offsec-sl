package com.example.jdbcsec;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * Data-access object for the {@code products} table.
 *
 * <p><b>VULNERABLE AS SHIPPED (Exercises 2 and 3).</b></p>
 * <ul>
 *   <li>{@link #searchByName} concatenates the search term into a {@code LIKE}
 *       pattern. A {@code UNION SELECT ...} payload can pull rows out of other
 *       tables (the {@code secret_notes} marker). Fix: bind the whole LIKE
 *       pattern as a {@link java.sql.PreparedStatement} parameter.</li>
 *   <li>{@link #searchSorted} concatenates the sort column (a SQL
 *       <i>identifier</i>) into {@code ORDER BY}. Identifiers CANNOT be bound as
 *       parameters, so this one needs an allowlist of known-good column names,
 *       not a prepared statement.</li>
 * </ul>
 *
 * <p>Do not change the method signatures; the tests in {@code ProductDaoTest}
 * are the specification.</p>
 */
public class ProductDao {

    private final Connection conn;

    public ProductDao(Connection conn) {
        this.conn = conn;
    }

    /**
     * Search products whose name contains {@code term}.
     *
     * <p>VULNERABLE: {@code term} is concatenated into the LIKE pattern. It also
     * breaks on a legitimate term containing a quote (e.g. {@code O'Brien}),
     * which is the same root cause as the injection.</p>
     */
    public List<Product> searchByName(String term) throws SQLException {
        String sql = "SELECT id, name, price_cents FROM products "
                + "WHERE name LIKE '%" + term + "%' ORDER BY name";
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            return read(rs);
        }
    }

    /**
     * Search products, ordered by a caller-chosen column.
     *
     * <p>VULNERABLE: {@code sortColumn} is concatenated into ORDER BY with no
     * validation. A SQL identifier cannot be a bound parameter, so the fix is an
     * allowlist: map the caller's choice to a known column name and fall back to
     * a safe default for anything unrecognised.</p>
     */
    public List<Product> searchSorted(String term, String sortColumn) throws SQLException {
        String sql = "SELECT id, name, price_cents FROM products "
                + "WHERE name LIKE '%" + term + "%' ORDER BY " + sortColumn;
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            return read(rs);
        }
    }

    private static List<Product> read(ResultSet rs) throws SQLException {
        List<Product> out = new ArrayList<>();
        while (rs.next()) {
            out.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getInt("price_cents")));
        }
        return out;
    }
}
