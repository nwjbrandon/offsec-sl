package com.example.misconfig;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * SJD-100 Module 06 lab: a tiny, learner-owned Spring Boot app shipped
 * DELIBERATELY MISCONFIGURED.
 *
 * Run it on YOUR OWN machine only:
 *     mvn spring-boot:run
 * then probe it with curl, e.g.:
 *     curl -i http://localhost:8080/api/hello
 *     curl -i http://localhost:8080/actuator/env        # leaks everything (as shipped)
 *     curl -i http://localhost:8080/api/boom             # leaks a stack trace (as shipped)
 *
 * There is no remote target. The only "attacker" is you, probing your own app
 * to see what it leaks, then hardening the configuration until it stops.
 *
 * The misconfigurations live in:
 *   - src/main/resources/application.properties  (actuator, errors, banner, secret)
 *   - PermissiveCorsConfig.java                  (wildcard CORS)
 *   - the ABSENCE of a security-headers filter   (missing headers)
 */
@SpringBootApplication
public class MisconfigApplication {
    public static void main(String[] args) {
        SpringApplication.run(MisconfigApplication.class, args);
    }
}
