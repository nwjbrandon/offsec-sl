package com.example.notes;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Tiny console entry point so you can BUILD and RUN the app before you fix it.
 *
 * Expected behaviour on the UNFIXED (vulnerable) code:
 *   - An undefined role ("ghost") is granted a dangerous action. That is the
 *     fail-open bug you will find in {@link AccessGate}.
 *   - A note name containing "../" escapes the notes directory. That is the
 *     input-trust-boundary bug you will find in {@link NoteStore}.
 */
public final class App {

    private App() {
    }

    public static void main(String[] args) throws Exception {
        AccessGate gate = new AccessGate();
        System.out.println("reader may read?   " + gate.canAccess("reader", "read"));
        System.out.println("reader may delete? " + gate.canAccess("reader", "delete"));
        // On the vulnerable version the next line prints TRUE: an unknown role
        // is handed a destructive permission. That should never happen.
        System.out.println("ghost  may delete? " + gate.canAccess("ghost", "delete"));

        // Set up a throwaway notes directory and a sibling "secret" file.
        Path tmp = Files.createTempDirectory("notes-demo");
        Path notesDir = Files.createDirectory(tmp.resolve("notes"));
        Files.writeString(notesDir.resolve("welcome.txt"), "Welcome to Secure Notes.");
        Files.writeString(tmp.resolve("secret.txt"), "DB_PASSWORD=hunter2");

        NoteStore store = new NoteStore(notesDir);
        System.out.println("welcome.txt => " + store.load("welcome.txt"));
        // On the vulnerable version the next line LEAKS the secret file that
        // lives outside the notes directory, via a path-traversal note name.
        System.out.println("../secret.txt => " + store.load("../secret.txt"));
    }
}
