package com.securityexpert.nexus.ui2.service.security;

import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/**
 * A servlet-independent view of one HTTP request, as the {@code E1}-{@code E6}
 * chain needs it (contract §7). Kept free of any servlet type so
 * {@link GateChain} is testable without a servlet container or MockMvc; a
 * thin adapter extracts this from the real {@code HttpServletRequest}.
 */
public record GateRequest(
        String method,
        Optional<String> sessionCookieRawValue,
        Optional<String> csrfHeader,
        Optional<String> origin,
        String actionId,
        Optional<String> targetRef,
        ProductModuleId domainModule) {

    /**
     * A request with no module ground: a shell route, a capability probe, or a caller that does not know the module (the
     * refusal then stays the action's own). {@code domainModule} is the business module a {@code DOMAIN} route belongs to
     * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.3): when E4 refuses an actor that holds no entitlement to it, the
     * refusal is {@code 403 MODULE_ACCESS_DENIED} naming the module.
     */
    public GateRequest(String method, Optional<String> sessionCookieRawValue, Optional<String> csrfHeader,
            Optional<String> origin, String actionId, Optional<String> targetRef) {
        this(method, sessionCookieRawValue, csrfHeader, origin, actionId, targetRef, null);
    }

    public boolean isStateChanging() {
        return switch (method.toUpperCase()) {
            case "POST", "PUT", "PATCH", "DELETE" -> true;
            default -> false;
        };
    }
}
