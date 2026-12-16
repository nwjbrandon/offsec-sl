package com.example.xss;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Stored-XSS security test. FAILS against the shipped template (th:utext) and
 * PASSES once the template uses Thymeleaf's default escaping (th:text).
 */
@SpringBootTest
@AutoConfigureMockMvc
class GuestbookControllerTest {

    @Autowired
    MockMvc mvc;

    private static final String PAYLOAD = "<script>alert('stored')</script>";

    @Test
    void storedMessageIsEncodedWhenRendered() throws Exception {
        // Store the benign proof payload.
        mvc.perform(post("/guestbook").param("message", PAYLOAD))
           .andExpect(status().is3xxRedirection());

        // Render the page and assert the stored value is inert, encoded text.
        mvc.perform(get("/guestbook"))
           .andExpect(status().isOk())
           .andExpect(content().string(containsString("&lt;script&gt;")))
           .andExpect(content().string(not(containsString("<script>alert"))));
    }
}
