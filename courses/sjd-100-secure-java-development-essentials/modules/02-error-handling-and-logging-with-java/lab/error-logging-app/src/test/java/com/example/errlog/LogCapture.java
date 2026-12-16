package com.example.errlog;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.List;
import org.slf4j.LoggerFactory;

/**
 * Test helper: attaches an in-memory Logback appender to a class's logger so a
 * test can assert on exactly what was logged. This is how the tests "read" the
 * log without touching a file.
 *
 * <p>Usage:</p>
 * <pre>
 *   LogCapture cap = LogCapture.on(AuthService.class);
 *   new AuthService().authenticate("alice", "pw");
 *   assertFalse(cap.anyMessageContains("pw"));
 *   cap.detach();
 * </pre>
 */
final class LogCapture {

    private final Logger logger;
    private final ListAppender<ILoggingEvent> appender;

    private LogCapture(Logger logger, ListAppender<ILoggingEvent> appender) {
        this.logger = logger;
        this.appender = appender;
    }

    static LogCapture on(Class<?> type) {
        Logger logger = (Logger) LoggerFactory.getLogger(type);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return new LogCapture(logger, appender);
    }

    List<ILoggingEvent> events() {
        return appender.list;
    }

    /** The fully formatted message of each captured event (with {} filled in). */
    boolean anyMessageContains(String needle) {
        return events().stream()
                .anyMatch(e -> e.getFormattedMessage().contains(needle));
    }

    /** True if any captured message contains a raw CR or LF character. */
    boolean anyMessageHasLineBreak() {
        return events().stream()
                .anyMatch(e -> e.getFormattedMessage().indexOf('\n') >= 0
                        || e.getFormattedMessage().indexOf('\r') >= 0);
    }

    void detach() {
        logger.detachAppender(appender);
        appender.stop();
    }
}
