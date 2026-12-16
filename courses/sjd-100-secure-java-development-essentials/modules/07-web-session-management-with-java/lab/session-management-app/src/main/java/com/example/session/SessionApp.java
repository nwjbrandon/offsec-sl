package com.example.session;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Tiny Spring Boot entry point so you can BUILD and RUN the app, then exercise
 * its session lifecycle with curl.
 *
 * <p>Run it:  {@code mvn spring-boot:run}  (serves on http://localhost:8080).
 * Then:
 * <pre>
 *   curl -i -c jar.txt http://localhost:8080/                 # anonymous id A
 *   curl -i -b jar.txt -c jar.txt \
 *        -d "username=alice&amp;password=password" \
 *        http://localhost:8080/login                          # log in
 *   curl -s -b jar.txt http://localhost:8080/whoami           # read id + user
 * </pre>
 *
 * <p>On the shipped (vulnerable) {@link SecurityConfig} the id does NOT change
 * at login (session fixation, CWE-384), logout does not invalidate it
 * (CWE-613), there are no timeouts, and CSRF is disabled (CWE-352). Success in
 * this lab is measured by {@code SessionManagementTest}, which fails on the
 * vulnerable config and passes once you apply the fix.</p>
 */
@SpringBootApplication
public class SessionApp {

    public static void main(String[] args) {
        SpringApplication.run(SessionApp.class, args);
    }
}
