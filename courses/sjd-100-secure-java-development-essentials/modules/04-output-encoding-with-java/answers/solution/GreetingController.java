package com.example.xss;

import org.owasp.encoder.Encode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * SOLUTION for the reflected-XSS sink.
 *
 * The page is still built by hand, so Thymeleaf cannot help: we encode each
 * occurrence of the untrusted value FOR ITS OWN CONTEXT using the OWASP Java
 * Encoder.
 *   - HTML text content (inside <h1>)        -> Encode.forHtml(..)
 *   - HTML attribute value (value="..")       -> Encode.forHtmlAttribute(..)
 *
 * Using forHtml for the attribute would also work for THIS markup (the value
 * is double-quoted), but forHtmlAttribute is the correct, context-specific
 * choice and is safe even for unquoted/single-quoted attributes.
 */
@Controller
public class GreetingController {

    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    public String greet(@RequestParam(defaultValue = "friend") String name) {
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
            """.formatted(Encode.forHtml(name), Encode.forHtmlAttribute(name));
    }
}
