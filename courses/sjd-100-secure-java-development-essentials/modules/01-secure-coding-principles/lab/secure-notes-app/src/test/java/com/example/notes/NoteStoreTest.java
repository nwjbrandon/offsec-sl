package com.example.notes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests for {@link NoteStore}.
 *
 * <p>{@code loadsRealNote} already passes. {@code rejectsPathTraversal}
 * FAILS against the shipped (vulnerable) code, which happily reads a file
 * outside the base directory. Refactor {@link NoteStore} to validate the
 * input and keep the read inside {@code baseDir} so this test turns green.
 * Your fix must throw {@link SecurityException} on a rejected name.</p>
 */
class NoteStoreTest {

    @TempDir
    Path tmp;

    @Test
    void loadsRealNote() throws IOException {
        Path notesDir = Files.createDirectory(tmp.resolve("notes"));
        Files.writeString(notesDir.resolve("hello.txt"), "hi");

        NoteStore store = new NoteStore(notesDir);
        assertEquals("hi", store.load("hello.txt"));
    }

    @Test
    void rejectsPathTraversal() throws IOException {
        // A secret file that lives OUTSIDE the notes directory.
        Files.writeString(tmp.resolve("secret.txt"), "TOP SECRET");
        Path notesDir = Files.createDirectory(tmp.resolve("notes"));

        NoteStore store = new NoteStore(notesDir);
        assertThrows(
                SecurityException.class,
                () -> store.load("../secret.txt"),
                "A name that escapes the base directory must be rejected (input trust boundary).");
    }
}
