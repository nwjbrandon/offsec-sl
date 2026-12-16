package com.example.jdbcsec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Specification for {@link ProductDao}. Requires the local Docker database to be
 * running ({@code docker compose up -d}).
 *
 * <p>On the shipped (vulnerable) code {@code searchWithApostropheWorks},
 * {@code unionInjectionCannotExtractMarker} and {@code sortColumnIsAllowlisted}
 * FAIL. Your fixes (bound LIKE parameter + an ORDER BY allowlist) must make them
 * pass without breaking {@code legitimateSearchWorks}.</p>
 */
class ProductDaoTest {

    /** The benign canary planted in secret_notes by db/init.sql. */
    private static final String MARKER = "LAB-MARKER-7F3A2B9E";

    private Connection conn;
    private ProductDao dao;

    @BeforeEach
    void setUp() throws Exception {
        conn = Db.open();
        dao = new ProductDao(conn);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (conn != null) {
            conn.close();
        }
    }

    @Test
    void legitimateSearchWorks() throws Exception {
        List<Product> hits = dao.searchByName("Widget");
        assertEquals(2, hits.size(), "expects 'Blue Widget' and 'Red Widget'");
        assertTrue(hits.stream().allMatch(p -> p.name().contains("Widget")));
    }

    @Test
    void searchWithApostropheWorks() throws Exception {
        // A legitimate search term containing a quote. String concatenation
        // produces broken SQL (and is injectable); a bound parameter handles the
        // quote as ordinary data.
        List<Product> hits = dao.searchByName("O'Brien");
        assertEquals(1, hits.size());
        assertEquals("O'Brien Special", hits.get(0).name());
    }

    @Test
    void unionInjectionCannotExtractMarker() throws Exception {
        // UNION-based injection through the search term tries to append rows from
        // secret_notes. Parameterization makes the payload a literal search
        // string, so the marker never comes back.
        String payload = "' UNION SELECT id, body, 0 FROM secret_notes --";
        List<Product> hits = dao.searchByName(payload);
        assertTrue(hits.stream().noneMatch(p -> p.name().contains(MARKER)),
                "the secret marker must never come back through a product search");
    }

    @Test
    void sortColumnIsAllowlisted() throws Exception {
        // A known-good sort column works: empty term matches all four products,
        // ordered by price ascending puts the 500-cent item first.
        List<Product> byPrice = dao.searchSorted("", "price_cents");
        assertEquals("O'Brien Special", byPrice.get(0).name());

        // An unrecognised / malicious sort column must NOT reach the SQL. The
        // allowlist fix falls back to a safe default column and still returns
        // rows; the vulnerable version errors (or injects) instead.
        List<Product> bogus = dao.searchSorted("", "price_cents; DROP TABLE products --");
        assertFalse(bogus.isEmpty(),
                "an unknown sort column must fall back to a safe default, not error or inject");
    }
}
