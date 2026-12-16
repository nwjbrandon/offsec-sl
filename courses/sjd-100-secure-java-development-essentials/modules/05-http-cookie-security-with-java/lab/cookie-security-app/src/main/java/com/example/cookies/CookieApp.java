package com.example.cookies;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Tiny Spring Boot entry point so you can BUILD and RUN the app, then inspect
 * the Set-Cookie response headers it sends.
 *
 * <p>Run it:  {@code mvn spring-boot:run}  (serves on http://localhost:8080).
 * Then:       {@code curl -i -X POST localhost:8080/login -d username=alice}
 * and read the {@code Set-Cookie:} lines.</p>
 *
 * <p>On the shipped (vulnerable) code those cookies are missing HttpOnly,
 * Secure and SameSite, and one of them carries sensitive data in cleartext.
 * Success in this lab is measured by the JUnit test
 * ({@code SetCookieHeaderTest}), which asserts the header contents.</p>
 */
@SpringBootApplication
public class CookieApp {

    public static void main(String[] args) {
        SpringApplication.run(CookieApp.class, args);
    }
}
