package com.example.vulnnotes;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Data access for notes.
 *
 * FLAW F8 - Module 08 (SQL Injection): searchByTitle builds SQL by string
 * concatenation (CWE-89). The payload
 *     ' UNION SELECT id, 'x', 'x', body FROM secret_notes --
 * leaks the LAB-MARKER canary out through the note search. The legitimate
 * term O'Brien also breaks the query.
 *
 * The FIX uses a bound parameter for the whole LIKE pattern:
 *     jdbc.query("... WHERE owner = ? AND title LIKE ?",
 *                rowMapper, owner, "%" + term + "%");
 */
@Repository
public class NoteRepository {

    private final JdbcTemplate jdbc;

    public NoteRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Note> findByOwner(String owner) {
        // Safe: parameterized. Shown as the "good" baseline to contrast with search.
        return jdbc.query(
                "SELECT id, owner, title, body FROM notes WHERE owner = ? ORDER BY id",
                (rs, i) -> new Note(rs.getLong("id"), rs.getString("owner"),
                        rs.getString("title"), rs.getString("body")),
                owner);
    }

    public List<Note> searchByTitle(String owner, String term) {
        // VULNERABLE: term is concatenated straight into the SQL text.
        String sql = "SELECT id, owner, title, body FROM notes "
                   + "WHERE owner = '" + owner + "' "
                   + "AND title LIKE '%" + term + "%' ORDER BY id";
        return jdbc.query(sql,
                (rs, i) -> new Note(rs.getLong("id"), rs.getString("owner"),
                        rs.getString("title"), rs.getString("body")));
    }

    public void add(String owner, String title, String body) {
        jdbc.update("INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)",
                owner, title, body);
    }
}
