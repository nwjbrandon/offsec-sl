package com.example.jdbcsec;

import java.sql.Connection;

/**
 * Console demo so you can SEE the vulnerable behaviour before you fix it, then
 * watch it stop once your fixes are in. Requires the Docker database to be
 * running (see lab/README.md): {@code docker compose up -d} first.
 *
 * <p>Run it with:  {@code mvn -q compile exec:java}</p>
 *
 * <p>On the UNFIXED code you should see the auth-bypass "succeed" (a role comes
 * back for a login with no valid password) and the UNION injection print the
 * {@code LAB-MARKER-7F3A2B9E} canary through the product search. After you fix
 * {@link UserDao} and {@link ProductDao}, the bypass returns empty and the
 * marker never appears.</p>
 */
public final class App {

    private App() {
    }

    public static void main(String[] args) throws Exception {
        try (Connection c = Db.open()) {
            UserDao users = new UserDao(c);
            ProductDao products = new ProductDao(c);

            System.out.println("== Legitimate login (alice / alice-pw) ==");
            System.out.println("  role = " + users.authenticate("alice", "alice-pw"));

            System.out.println("== Auth-bypass attempt  ( ' OR '1'='1' -- ) ==");
            System.out.println("  role = " + users.authenticate("' OR '1'='1' --", "anything"));

            System.out.println("== Legitimate search (Widget) ==");
            products.searchByName("Widget").forEach(p -> System.out.println("  " + p));

            System.out.println("== UNION-injection attempt (tries to leak the canary) ==");
            String payload = "' UNION SELECT id, body, 0 FROM secret_notes --";
            products.searchByName(payload).forEach(p -> System.out.println("  " + p));
        }
    }
}
