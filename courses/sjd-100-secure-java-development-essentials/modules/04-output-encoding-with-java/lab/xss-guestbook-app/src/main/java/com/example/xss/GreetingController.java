package com.example.xss;

import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * REFLECTED XSS sink (Exercises 2-4).
 *
 * This controller builds an HTML page BY HAND and returns it as the response
 * body. Because the string never passes through Thymeleaf, the template
 * engine's auto-escaping never runs: whatever encoding happens, you must do
 * yourself. As shipped, it does none.
 *
 * The same untrusted value ('name') is placed into TWO different output
 * contexts, which need TWO different encoders:
 *   1. HTML text content   (inside the <h1> element)      -> Encode.forHtml
 *   2. HTML attribute value (the value="" of the input)   -> Encode.forHtmlAttribute
 */
@Controller
public class GreetingController {

    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    public String greet(@RequestParam(defaultValue = "friend") String name) {
        // VULNERABLE: 'name' is reflected raw into HTML text AND into an
        // attribute value with no context-aware encoding. A benign proof
        // payload such as  <script>alert('xss')</script>  will execute.
        return """
            <!DOCTYPE html>
            <html lang="en">
            <head><meta charset="UTF-8"><title>Greeting</title></head>
            <body>
              <h1>Hello, %s!</h1>
              <form action="/greet" method="get">
                <input name="name" value="%s">
                <button type="submit">Greet again</button>
              </form>
            </body>
            </html>
            """.formatted(name, name);
    }
}
