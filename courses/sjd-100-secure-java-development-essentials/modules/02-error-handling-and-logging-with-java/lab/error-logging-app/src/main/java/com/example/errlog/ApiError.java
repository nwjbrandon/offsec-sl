package com.example.errlog;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Turns a caught exception into the message a REMOTE CALLER (the "client")
 * sees. This stands in for an exception handler in a web controller.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 02 lab).</b> The shipped
 * {@link #toClientMessage(Exception)} returns the full exception text and
 * stack trace to the caller. That is information exposure through an error
 * message (CWE-209): it leaks class names, file paths, library versions and
 * sometimes secrets embedded in the exception message. Your job in Exercise 3
 * is to fail securely -- log the detail on the server, return a generic
 * message plus a reference id to the client.</p>
 */
public class ApiError {

    private static final Logger log = LoggerFactory.getLogger(ApiError.class);

    /**
     * Build the message returned to the caller for a failed request.
     *
     * @param e the exception that was caught server-side
     * @return the text sent back to the client
     */
    public String toClientMessage(Exception e) {
        // TODO(lab, Exercise 3): this leaks internals to the client (CWE-209).
        // Fail securely instead:
        //   - log the FULL detail server-side (so operators can debug), and
        //   - return a GENERIC message plus a correlation/reference id, so a
        //     user can quote the id in a support ticket without you leaking
        //     anything sensitive.
        StringWriter sw = new StringWriter();
        e.printStackTrace(new PrintWriter(sw));
        return "Internal error: " + e + System.lineSeparator() + sw;
    }
}
