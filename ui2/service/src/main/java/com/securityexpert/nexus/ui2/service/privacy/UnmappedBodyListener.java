package com.securityexpert.nexus.ui2.service.privacy;

/**
 * Told by {@link PrivacyMaskingResponseBodyAdvice} when a replay viewer (aiview) response body had a type the advice does
 * not list and therefore went through the generic masking pass (PO decision 2026-12-15, Mythos M-04). Called at most once
 * per endpoint and body type per hour. Implementations must not block the request and must never throw; the arguments are
 * the route pattern and the body class name, never a value.
 */
@FunctionalInterface
public interface UnmappedBodyListener {

    /**
     * @param endpoint the route pattern ({@code GET /api/v2/things/{id}}), never the request path with its values
     * @param bodyType the fully qualified class name of the body
     */
    void onUnmappedBody(String endpoint, String bodyType);
}
