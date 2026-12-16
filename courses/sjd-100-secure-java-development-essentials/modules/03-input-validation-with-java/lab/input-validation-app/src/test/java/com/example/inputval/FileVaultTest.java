package com.example.inputval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Exercise 1 tests for {@link FileVault} (path traversal, CWE-22).
 *
 * <p>{@code servesFileInsideVault} already passes. {@code rejectsPathTraversal}
 * and {@code rejectsNullByteAndSlashes} FAIL against the shipped (vulnerable)
 * code, which happily reads a file outside the vault. Add allowlist +
 * canonicalization to {@link FileVault#read} so they turn green, throwing
 * {@link InvalidInputException} on a rejected name.</p>
 */
class FileVaultTest {

    @TempDir
    Path tmp;

    private FileVault vaultWithSecretOutside() throws IOException {
        // A benign marker file OUTSIDE the vault directory.
        Files.writeString(tmp.resolve("top-secret.txt"), "BENIGN LAB MARKER");
        Path vaultDir = Files.createDirectory(tmp.resolve("vault"));
        Files.writeString(vaultDir.resolve("welcome.txt"), "hi");
        return new FileVault(vaultDir);
    }

    @Test
    void servesFileInsideVault() throws IOException {
        FileVault vault = vaultWithSecretOutside();
        assertEquals("hi", vault.read("welcome.txt"));
    }

    @Test
    void rejectsPathTraversal() throws IOException {
        FileVault vault = vaultWithSecretOutside();
        assertThrows(
                InvalidInputException.class,
                () -> vault.read("../top-secret.txt"),
                "A name that escapes the vault must be rejected (CWE-22).");
    }

    @Test
    void rejectsSlashesAndParentSegments() throws IOException {
        FileVault vault = vaultWithSecretOutside();
        // An absolute path and a nested traversal must both be rejected, not
        // just the literal "../" (a denylist on "../" alone is not enough).
        assertThrows(InvalidInputException.class, () -> vault.read("/etc/hostname"));
        assertThrows(InvalidInputException.class, () -> vault.read("sub/../../top-secret.txt"));
    }
}
