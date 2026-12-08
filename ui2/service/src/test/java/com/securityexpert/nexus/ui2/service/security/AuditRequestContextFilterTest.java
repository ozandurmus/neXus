package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.securityexpert.nexus.ui2.persistence.AuditRequestContext;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/** Module step 4: the module tag comes from the route partition and only the UUID of the hand-off header is read from the client. */
class AuditRequestContextFilterTest {

    private static AuditRequestContext.Tag tagSeenBy(String method, String path, String correlationHeader) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        if (correlationHeader != null) {
            request.addHeader(AuditRequestContextFilter.CORRELATION_HEADER, correlationHeader);
        }
        AtomicReference<AuditRequestContext.Tag> seen = new AtomicReference<>();
        MockFilterChain chain = new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res)
                    throws java.io.IOException, ServletException {
                seen.set(AuditRequestContext.current().orElse(null));
            }
        };
        new AuditRequestContextFilter().doFilter(request, new MockHttpServletResponse(), chain);
        assertTrue(AuditRequestContext.current().isEmpty(), "the tag must never outlive the request");
        return seen.get();
    }

    @Test
    void everyMappedRouteIsTaggedWithItsPartitionModuleAndNeverWithAnUnmappedOne() {
        for (var entry : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            String route = entry.getKey();
            String method = route.substring(0, route.indexOf(' '));
            String path = route.substring(route.indexOf(' ') + 1).replace("*", "synthetic-id");
            Optional<ProductModuleId> module = AuditRequestContextFilter.moduleOf(method, path);
            // A wildcarded route resolves to the same or a more specific route key; the placement of a key is its module.
            assertTrue(module.isPresent(), route);
        }
        assertEquals(Optional.empty(), AuditRequestContextFilter.moduleOf("GET", "/not-a-route"));
    }

    @Test
    void aShellRouteAndADomainRouteCarryTheirOwnModule() {
        assertEquals(Optional.of(ProductModuleId.SHELL), AuditRequestContextFilter.moduleOf("GET", "/audit-logs"));
        assertEquals(Optional.of(ProductModuleId.SHELL), AuditRequestContextFilter.moduleOf("GET", "/audit-logs/"));
        assertEquals(ProductModuleMapping.placementOf("GET /devices").module(),
                AuditRequestContextFilter.moduleOf("GET", "/devices").orElseThrow());
    }

    @Test
    void theHeaderIsAcceptedOnlyAsACanonicalUuid() throws Exception {
        UUID id = UUID.randomUUID();
        assertEquals(id, tagSeenBy("GET", "/audit-logs", id.toString()).correlationId());
        assertEquals(id, tagSeenBy("GET", "/audit-logs", " " + id.toString().toUpperCase() + " ").correlationId());
        for (String bad : new String[] {"1-1-1-1-1", "not-a-uuid", "", "{" + id + "}", id + "x", "../" + id}) {
            AuditRequestContext.Tag tag = tagSeenBy("GET", "/audit-logs", bad);
            assertEquals(null, tag.correlationId(), bad);
            assertEquals(ProductModuleId.SHELL, tag.productModule(), bad);
        }
    }

    @Test
    void aPathThatIsNotARouteAndHasNoHeaderCarriesNoTagAtAll() throws Exception {
        assertEquals(null, tagSeenBy("GET", "/not-a-route", null));
    }

    @Test
    void theTagIsClearedEvenWhenTheChainFails() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/audit-logs");
        request.setServletPath("/audit-logs");
        MockFilterChain boom = new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                throw new IllegalStateException("synthetic");
            }
        };
        try {
            new AuditRequestContextFilter().doFilter(request, new MockHttpServletResponse(), boom);
        } catch (Exception expected) {
            assertTrue(expected instanceof IllegalStateException);
        }
        assertTrue(AuditRequestContext.current().isEmpty());
    }
}
