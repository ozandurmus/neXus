package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * The notification feed: the list is open to every signed-in session (aiview included), marking read is an audited
 * write for the two administrators and never for aiview. The aiview action set is untouched by this action.
 */
class NotificationMarkReadSecurityRouteTest {

    @Test
    void markReadIsAnAdministratorActionAndNeverAiview() {
        var registry = new ActionRegistry();
        assertEquals(Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.NOTIFICATIONS_MARK_READ).orElseThrow().requiredRoleTokens());
        assertFalse(registry.find(ActionRegistry.NOTIFICATIONS_MARK_READ).orElseThrow().requiredRoleTokens()
                .contains(RoleToken.REPLAY_VIEWER));
        // The list is open to every role (aiview included): the read route names all of them.
        assertEquals(ActionRegistry.ALL_ROLES, registry.find(ActionRegistry.NOTIFICATIONS_READ).orElseThrow().requiredRoleTokens());
    }

    @Test
    void theRoutesMapToTheirOwnActions() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.NOTIFICATIONS_READ, method.invoke(interceptor, "GET", "/notifications"));
        assertEquals(ActionRegistry.NOTIFICATIONS_MARK_READ, method.invoke(interceptor, "POST", "/notifications/read"));
        assertNull(method.invoke(interceptor, "GET", "/notifications/read"));
        assertNull(method.invoke(interceptor, "PUT", "/notifications/read"));
        assertNull(method.invoke(interceptor, "POST", "/notifications"));
    }
}
