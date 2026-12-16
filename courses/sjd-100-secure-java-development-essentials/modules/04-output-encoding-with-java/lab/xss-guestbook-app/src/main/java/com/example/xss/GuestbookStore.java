package com.example.xss;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.springframework.stereotype.Component;

/**
 * In-memory store for guestbook messages. Not persisted; cleared on restart.
 * Thread-safe so the stored-XSS demo works even with concurrent requests.
 *
 * NOTE: the store keeps the RAW message exactly as submitted. That is correct:
 * encoding is an OUTPUT concern, applied where the data is rendered, not at
 * storage time. See content.md, "Encode late, in the right context".
 */
@Component
public class GuestbookStore {

    private final List<String> messages = new CopyOnWriteArrayList<>();

    public void add(String message) {
        messages.add(message);
    }

    public List<String> all() {
        return List.copyOf(messages);
    }
}
