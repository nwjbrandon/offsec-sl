package com.example.notes;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * SOLUTION version of NoteStore (SJD-100 Module 01).
 *
 * Two layers of defense (defense in depth):
 *   1. Validate the note name against an ALLOWLIST as it crosses the trust
 *      boundary (letters, digits, dot, dash, underscore; no "..", no slash).
 *   2. Canonicalize the resolved path and confirm it stays inside baseDir.
 * A rejected name raises SecurityException, as the test requires.
 * Copy over src/main/java/com/example/notes/NoteStore.java to apply.
 */
public class NoteStore {

    private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9._-]+");

    private final Path baseDir;

    public NoteStore(Path baseDir) {
        this.baseDir = baseDir;
    }

    public String load(String noteName) throws IOException {
        // 1. Allowlist validation at the boundary.
        if (noteName == null || noteName.contains("..") || !SAFE_NAME.matcher(noteName).matches()) {
            throw new SecurityException("Invalid note name: " + noteName);
        }
        // 2. Defense in depth: canonicalize and confirm containment.
        Path base = baseDir.toAbsolutePath().normalize();
        Path file = base.resolve(noteName).normalize();
        if (!file.startsWith(base)) {
            throw new SecurityException("Note name escapes the base directory: " + noteName);
        }
        return Files.readString(file);
    }
}
