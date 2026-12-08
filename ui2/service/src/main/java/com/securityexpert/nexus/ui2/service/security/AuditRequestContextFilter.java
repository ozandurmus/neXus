package com.securityexpert.nexus.ui2.service.security;

import java.io.IOException;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.web.filter.OncePerRequestFilter;

import com.securityexpert.nexus.ui2.persistence.AuditRequestContext;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/**
 * Tags the request thread with the module of the route and the hand-off correlation ID
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 7.1), so every {@code authz_decisions} row and every {@code audit_log} row the
 * request causes carries them ({@link AuditRequestContext}).
 *
 * <ul>
 *   <li>{@code product_module} comes from the route's placement in {@link ProductModuleMapping} (the same route resolution as the
 *       gate, {@link RouteActionGate#resolveRouteKey}); it is never read from the request. A path that is not a mapped route (login,
 *       the internal-port ingest, a static file) is left untagged: NULL, not a guessed module.</li>
 *   <li>{@code correlation_id} is the {@value #CORRELATION_HEADER} header when, and only when, it is a canonical UUID; any other
 *       value is ignored (the request is not refused, the rows simply carry no correlation).</li>
 * </ul>
 *
 * <p>Registered ahead of the Spring Security chain (see {@code AuditRequestContextConfiguration}) so the gate's own decision row is
 * tagged too, and always cleared in a {@code finally}: a pooled thread never carries a tag into its next request.</p>
 */
public final class AuditRequestContextFilter extends OncePerRequestFilter {

    public static final String CORRELATION_HEADER = "X-Overwatch-Correlation-Id";

    private static final Pattern CANONICAL_UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        try {
            AuditRequestContext.set(moduleOf(request.getMethod(), request.getServletPath()).orElse(null),
                    parseCorrelationId(request.getHeader(CORRELATION_HEADER)).orElse(null));
            chain.doFilter(request, response);
        } finally {
            AuditRequestContext.clear();
        }
    }

    /** The module of the route a request resolves to, empty for a path that is not a mapped route. */
    static Optional<ProductModuleId> moduleOf(String method, String servletPath) {
        String path = servletPath.length() > 1 && servletPath.endsWith("/")
                ? servletPath.substring(0, servletPath.length() - 1)
                : servletPath;
        String routeKey = RouteActionGate.resolveRouteKey(ProductModuleMapping.PLACEMENT_BY_ROUTE.keySet(), method, path);
        ProductModuleMapping.Placement placement = ProductModuleMapping.placementOf(routeKey);
        return placement == null ? Optional.empty() : Optional.of(placement.module());
    }

    /** The UUID of a canonical-form value (header or query parameter), empty for a missing or malformed one. */
    public static Optional<UUID> parseCorrelationId(String headerValue) {
        if (headerValue == null || !CANONICAL_UUID.matcher(headerValue.trim()).matches()) {
            return Optional.empty();
        }
        return Optional.of(UUID.fromString(headerValue.trim()));
    }
}
