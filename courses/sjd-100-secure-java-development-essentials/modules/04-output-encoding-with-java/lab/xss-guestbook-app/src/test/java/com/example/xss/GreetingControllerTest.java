package com.example.xss;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Reflected-XSS security tests. These FAIL against the shipped (vulnerable)
 * GreetingController and PASS once you apply context-aware encoding.
 *
 * "Success" for the lab = the benign proof payload is returned as inert,
 * encoded text, never as a live tag or a broken-out attribute.
 */
@SpringBootTest
@AutoConfigureMockMvc
class GreetingControllerTest {

    @Autowired
    MockMvc mvc;

    // Benign proof payloads. alert('...') is a harmless marker, not an exploit.
    private static final String HTML_PAYLOAD = "<script>alert('xss')</script>";
    private static final String ATTR_PAYLOAD = "\"><img src=x onerror=alert(1)>";

    @Test
    void reflectedNameIsEncodedInHtmlTextContext() throws Exception {
        mvc.perform(get("/greet").param("name", HTML_PAYLOAD))
           .andExpect(status().isOk())
           // the payload must appear as inert, encoded text ...
           .andExpect(content().string(containsString("&lt;script&gt;")))
           // ... and never as a live <script> tag.
           .andExpect(content().string(not(containsString("<script>alert"))));
    }

    @Test
    void reflectedNameIsEncodedInHtmlAttributeContext() throws Exception {
        mvc.perform(get("/greet").param("name", ATTR_PAYLOAD))
           .andExpect(status().isOk())
           // the attacker must not be able to close value="" and inject a tag.
           .andExpect(content().string(not(containsString("value=\"\"><img"))));
    }
}
