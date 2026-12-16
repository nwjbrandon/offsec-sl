package com.example.jdbcsec;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * Opens a JDBC connection to the local lab database (the Docker container from
 * docker-compose.yml). The app connects as the least-privilege {@code app_user}
 * role, never as the postgres superuser.
 *
 * <p>Connection details default to the Docker Compose setup but can be
 * overridden with the environment variables {@code DB_URL}, {@code DB_USER} and
 * {@code DB_PASSWORD} if you run the database somewhere else.</p>
 *
 * <p>This class is intentionally boring: there is no SQL here, so there is
 * nothing to fix. The vulnerabilities live in {@link UserDao} and
 * {@link ProductDao}.</p>
 */
public final class Db {

    private Db() {
    }

    private static String env(String key, String fallback) {
        String value = System.getenv(key);
        return (value == null || value.isBlank()) ? fallback : value;
    }

    /** Open a new connection as the least-privilege application role. */
    public static Connection open() throws SQLException {
        String url = env("DB_URL", "jdbc:postgresql://localhost:5432/labdb");
        String user = env("DB_USER", "app_user");
        String password = env("DB_PASSWORD", "app_pw");
        return DriverManager.getConnection(url, user, password);
    }
}
