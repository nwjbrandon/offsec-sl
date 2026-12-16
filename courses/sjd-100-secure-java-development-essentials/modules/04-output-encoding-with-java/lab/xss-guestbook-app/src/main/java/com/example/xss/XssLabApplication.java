package com.example.xss;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * SJD-100 Module 04 lab: a tiny, learner-owned web app with two XSS sinks.
 *
 * Run it on YOUR OWN machine only:
 *     mvn spring-boot:run
 * then browse to http://localhost:8080/greet?name=friend
 * and      http://localhost:8080/guestbook
 *
 * There is no remote target. The only "attacker" is you, typing a BENIGN
 * proof payload into your own app to watch it misbehave, then fixing it.
 */
@SpringBootApplication
public class XssLabApplication {
    public static void main(String[] args) {
        SpringApplication.run(XssLabApplication.class, args);
    }
}
