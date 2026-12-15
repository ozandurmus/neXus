package com.securityexpert.nexus.ui2.service.boot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PlainHttpEndpointStartupWarningTest {

    private final List<LogRecord> records = new ArrayList<>();
    private final Logger logger = Logger.getLogger(PlainHttpEndpointStartupWarning.class.getName());
    private final Handler handler = new Handler() {
        @Override public void publish(LogRecord record) { records.add(record); }
        @Override public void flush() { }
        @Override public void close() { }
    };

    @BeforeEach
    void attach() { logger.addHandler(handler); }

    @AfterEach
    void detach() { logger.removeHandler(handler); }

    private static String text(LogRecord record) {
        return java.text.MessageFormat.format(record.getMessage(), record.getParameters() == null ? new Object[0] : record.getParameters());
    }

    @Test
    void aCountAboveZeroIsWarnedAboutOnceWithTheNumberOnly() {
        assertEquals(3, PlainHttpEndpointStartupWarning.warnIfAny(() -> 3));

        assertEquals(1, records.size());
        assertEquals(Level.WARNING, records.get(0).getLevel());
        String line = text(records.get(0));
        assertTrue(line.contains("[PAN_ENDPOINT_PLAIN_HTTP]") && line.contains("3 stored Palo Alto endpoint"), line);
    }

    @Test
    void noPlainHttpEndpointMeansNoWarning() {
        assertEquals(0, PlainHttpEndpointStartupWarning.warnIfAny(() -> 0));
        assertTrue(records.isEmpty());
    }

    @Test
    void aCountThatCannotBeReadNeverStopsStartup() {
        assertEquals(-1, PlainHttpEndpointStartupWarning.warnIfAny(() -> { throw new IllegalStateException("table missing"); }));
        assertEquals(1, records.size());
        assertTrue(records.get(0).getMessage().contains("could not be read"));
    }
}
