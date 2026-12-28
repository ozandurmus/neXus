package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

class HeapExhaustedAdviceTest {
    static final OutOfMemoryError ERROR = new OutOfMemoryError("synthetic");

    @RestController
    static class FailingController {
        @GetMapping("/api/v2/policy/devices/{id}") Object device(@PathVariable String id) { throw ERROR; }
    }

    final Logger logger = (Logger) LoggerFactory.getLogger(HeapExhaustedAdvice.class);
    final ListAppender<ILoggingEvent> logs = new ListAppender<>();

    @BeforeEach void capture() { logs.start(); logger.addAppender(logs); }
    @AfterEach void release() { logger.detachAppender(logs); }

    @Test void theLineNamesTheRouteTemplateAndTheOriginalErrorStillReachesTheContainer() {
        var mvc = MockMvcBuilders.standaloneSetup(new FailingController()).setControllerAdvice(new HeapExhaustedAdvice()).build();
        var thrown = assertThrows(ServletException.class,
                () -> mvc.perform(get("/api/v2/policy/devices/FW-TANGO-04?policy=SEC-ALPHA")));
        assertSame(ERROR, thrown.getCause(), "unhandled exactly as without the advice");
        assertTrue(thrown.getMessage().startsWith("Handler dispatch failed"));
        assertEquals(1, logs.list.size());
        var line = logs.list.get(0);
        assertEquals(Level.WARN, line.getLevel());
        String text = line.getFormattedMessage();
        assertTrue(text.matches("\\[HEAP] route=/api/v2/policy/devices/\\{id} usedMiB=\\d+ maxMiB=\\d+"), text);
        assertFalse(text.contains("FW-TANGO-04") || text.contains("SEC-ALPHA"), "no path or query value");
        assertNull(line.getThrowableProxy());
    }
}
