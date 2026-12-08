package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

class GlobalSearchControllerTest {
    @Test
    void refusesMissingShortAndLongQueries() {
        var controller = new GlobalSearchController(null);
        var request = new MockHttpServletRequest();
        assertEquals(HttpStatus.BAD_REQUEST, controller.search(null, null, request).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("a", null, request).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("a".repeat(101), null, request).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("ok", 0, request).getStatusCode());
    }

    @Test
    void rejectsUnknownGroupsAndUnboundedOffsets() {
        var controller = new GlobalSearchController(null);
        var request = new MockHttpServletRequest();
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("192.0.2.8", 20, "unknown", 0, request).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("192.0.2.8", 20, "routes", -1, request).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.search("192.0.2.8", 20, "routes", 10001, request).getStatusCode());
    }

    @Test
    void theReadActionAdmitsEveryBuiltInRole() {
        // Module structure step 2 (contract section 4.4): every role searches; the service keeps each to its modules.
        var actions = new ActionRegistry();
        assertEquals(java.util.Set.of(com.securityexpert.nexus.ui2.platform.RoleToken.values()),
                actions.find(ActionRegistry.GLOBAL_SEARCH_READ).orElseThrow().requiredRoleTokens());
    }
}
