package com.securityexpert.nexus.ui2.service.api;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.HandlerMapping;

/**
 * Names the route of a request that ran out of heap (debt tdb_recurring_eb2f90062a02). It handles nothing: it writes one
 * line and throws the same error again, so the client answer and the container's own error log stay as they are. The
 * line carries the route template only, never the path, the query, an identifier or a user.
 */
@RestControllerAdvice
public class HeapExhaustedAdvice {
    private static final Logger LOG = LoggerFactory.getLogger(HeapExhaustedAdvice.class);

    @ExceptionHandler(OutOfMemoryError.class)
    public void heapExhausted(OutOfMemoryError failure, HttpServletRequest request) {
        try {
            Object route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            Runtime runtime = Runtime.getRuntime();
            LOG.warn("[HEAP] route={} usedMiB={} maxMiB={}", route == null ? "unknown" : route,
                    (runtime.totalMemory() - runtime.freeMemory()) >> 20, runtime.maxMemory() >> 20);
        } catch (Throwable unlogged) {
            // No heap left even for the line: the original error below is what matters.
        }
        throw failure;
    }
}
