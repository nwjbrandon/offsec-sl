package com.example.vulnnotes;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * SJD-100 Module 09 capstone - deliberately-insecure notes app.
 *
 * Audit map (one representative flaw per earlier module):
 *   F2  Module 02  verbose error + credential logging  -> AuthController
 *   F3  Module 03  missing input validation            -> NotesController, NoteForm
 *   F4b Module 04  XSS / output-encoding gap            -> templates/notes.html
 *   F5c Module 05  insecure session cookie              -> application.properties
 *   F6  Module 06  security misconfiguration            -> application.properties, WebConfig
 *   F7  Module 07  session fixation + weak logout       -> AuthController
 *   F8  Module 08  SQL injection                        -> AuthController, NoteRepository
 *
 * Module 01 (Secure Coding Principles) is the lens for the whole review:
 * trust boundaries, validate input / encode output, fail securely, least
 * privilege, defense in depth.
 */
@SpringBootApplication
public class VulnNotesApplication {
    public static void main(String[] args) {
        SpringApplication.run(VulnNotesApplication.class, args);
    }
}
