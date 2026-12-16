package com.example.inputval;

import io.javalin.Javalin;
import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Map;

/**
 * Tiny Javalin web app so you can BUILD and RUN the lab before you fix it, then
 * watch the endpoints reject bad input once your fixes are in place.
 *
 * <p>Three endpoints, each backed by a service with a deliberate validation
 * flaw:</p>
 * <ul>
 *   <li>{@code GET  /download?name=welcome.txt}       &rarr; {@link FileVault} (Exercise 1, CWE-22)</li>
 *   <li>{@code GET  /quote?item=0&qty=3}              &rarr; {@link OrderService} (Exercise 2, CWE-129/190)</li>
 *   <li>{@code POST /register} (JSON body)            &rarr; {@link RegistrationService} (Exercise 3, CWE-20)</li>
 * </ul>
 *
 * <p>Expected behaviour on the UNFIXED code (see lab/README.md for the exact
 * curl commands):</p>
 * <pre>
 *   GET /download?name=../top-secret.txt   leaks a file OUTSIDE the vault
 *   GET /quote?item=99&qty=1               throws (array index, CWE-129)
 *   GET /quote?item=0&qty=999999999        overflows to a wrong total (CWE-190)
 *   POST /register {"username":"","age":999,...}  is accepted (CWE-20)
 * </pre>
 */
public final class App {

    private App() {
    }

    public static void main(String[] args) {
        // The vault directory sits under the working directory; top-secret.txt
        // lives ONE LEVEL UP from it, so "../top-secret.txt" escapes the vault.
        Path vaultDir = Path.of("vault");
        FileVault vault = new FileVault(vaultDir);
        OrderService orders = new OrderService();
        RegistrationService registrations = new RegistrationService();

        Javalin app = Javalin.create();

        // --- Exercise 1: file read (path traversal) -------------------------
        app.get("/download", ctx -> {
            String name = ctx.queryParam("name");
            if (name == null) {
                throw new InvalidInputException("Missing 'name' query parameter");
            }
            ctx.result(vault.read(name));
        });

        // --- Exercise 2: price quote (array index / integer overflow) -------
        app.get("/quote", ctx -> {
            int item = parseIntOrReject(ctx.queryParam("item"), "item");
            int qty = parseIntOrReject(ctx.queryParam("qty"), "qty");
            long totalCents = orders.quote(item, qty);
            ctx.json(Map.of("item", item, "qty", qty, "totalCents", totalCents));
        });

        // --- Exercise 3: registration (format/length/range validation) ------
        app.post("/register", ctx -> {
            RegistrationRequest req = ctx.bodyAsClass(RegistrationRequest.class);
            registrations.register(req);
            ctx.status(201).json(Map.of("status", "registered", "username", req.getUsername()));
        });

        // Rejected input -> 400 with a safe, generic message (Module 02: no leaks).
        app.exception(InvalidInputException.class, (e, ctx) ->
                ctx.status(400).json(Map.of("error", e.getMessage(), "reasons", e.reasons())));
        // Unknown/missing file -> 404 (not a 500 stack trace).
        app.exception(NoSuchFileException.class, (e, ctx) ->
                ctx.status(404).json(Map.of("error", "File not found")));
        app.exception(IOException.class, (e, ctx) ->
                ctx.status(404).json(Map.of("error", "File not found")));

        app.start(7070);
        System.out.println("Input-validation lab running on http://localhost:7070");
    }

    /**
     * Type check: turn a query-string value into an int, rejecting non-numeric
     * input instead of letting a NumberFormatException escape as a 500.
     */
    private static int parseIntOrReject(String raw, String field) {
        if (raw == null) {
            throw new InvalidInputException("Missing '" + field + "' query parameter");
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new InvalidInputException("'" + field + "' must be an integer");
        }
    }
}
