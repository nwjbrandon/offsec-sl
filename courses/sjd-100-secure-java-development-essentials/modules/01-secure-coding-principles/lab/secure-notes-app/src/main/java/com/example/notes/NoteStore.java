package com.example.notes;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Loads a note file by name from a fixed base directory.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 01 lab).</b> This class contains a
 * DELIBERATE secure-coding principle violation for you to find and fix.
 * Do not copy this pattern into real code.</p>
 */
public class NoteStore {

    private final Path baseDir;

    public NoteStore(Path baseDir) {
        this.baseDir = baseDir;
    }

    /**
     * @param noteName the file name to load, supplied by the caller/user
     * @return the note's text content
     * @throws IOException if the file cannot be read
     */
    public String load(String noteName) throws IOException {
        // Build the path by trusting the caller-supplied name exactly as given.
        // TODO(lab): this is the bug. The name crosses a trust boundary
        //            without any validation. Which principle does it violate?
        Path file = baseDir.resolve(noteName);
        return Files.readString(file);
    }
}
