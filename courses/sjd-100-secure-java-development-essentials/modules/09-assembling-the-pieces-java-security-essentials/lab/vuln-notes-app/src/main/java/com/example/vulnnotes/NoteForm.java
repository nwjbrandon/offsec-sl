package com.example.vulnnotes;

/**
 * FLAW F3 - Module 03 (Input Validation): this form-backing object carries NO
 * constraints, and NotesController never validates it (CWE-20). A caller can
 * post an empty title or a multi-megabyte body straight into the database.
 *
 * The FIX adds Jakarta Bean Validation constraints here, e.g.:
 *     @NotBlank @Size(max = 120) String title
 *     @NotBlank @Size(max = 5000) String body
 * and marks the controller parameter @Valid so a bad request becomes 400,
 * not a bad row.
 */
public class NoteForm {
    private String title;
    private String body;

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getBody() { return body; }
    public void setBody(String body) { this.body = body; }
}
