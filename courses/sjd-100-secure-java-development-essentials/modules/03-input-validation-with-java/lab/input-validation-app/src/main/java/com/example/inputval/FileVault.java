package com.example.inputval;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Serves files by name from a fixed vault directory. Backs the
 * {@code GET /download?name=...} endpoint.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 03 lab, Exercise 1).</b> This class
 * contains a DELIBERATE path-traversal vulnerability (CWE-22). The file name
 * crosses a trust boundary and is used to build a path with neither an
 * allowlist nor canonicalization, so {@code name=../top-secret.txt} escapes the
 * vault. Do not copy this pattern into real code.</p>
 */
public class FileVault {

    private final Path baseDir;

    // When your fix needs an anchored allowlist, this is the pattern to use.
    // (Left here, unused, as a hint. matches() requires the WHOLE string to match.)
    // private static final java.util.regex.Pattern SAFE_NAME =
    //         java.util.regex.Pattern.compile("[A-Za-z0-9._-]+");

    public FileVault(Path baseDir) {
        this.baseDir = baseDir;
    }

    /**
     * Read a file from the vault by name.
     *
     * @param name the file name, supplied by the request (UNTRUSTED input)
     * @return the file's text content
     * @throws IOException if the file cannot be read
     */
    public String read(String name) throws IOException {
        // TODO(lab, Exercise 1): this is the bug. 'name' crosses a trust
        //   boundary and is resolved against baseDir with NO validation and NO
        //   canonicalization, so "../top-secret.txt" escapes the vault (CWE-22).
        //   Fix:
        //     1. Allowlist the raw name with an anchored matches() regex and
        //        reject anything containing "..".
        //     2. Defense in depth: resolve + normalize() the path, then confirm
        //        it still startsWith(baseDir.toAbsolutePath().normalize()).
        //   Throw InvalidInputException on any rejected name.
        Path file = baseDir.resolve(name);
        return Files.readString(file);
    }
}
