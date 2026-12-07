package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.util.Objects;

import jakarta.servlet.http.HttpServletRequest;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The one check behind every event-trigger write and behind the status field {@code mayWrite}: the session's actor holds the
 * action's role (security_admin) and the session is not the aiview persona. A client therefore never reads a role token.
 */
public final class EventTriggerWriteGuard {

    private final ActionRegistry actions;
    private final RbacEvaluator rbac;
    private final Clock clock;

    public EventTriggerWriteGuard(ActionRegistry actions, RbacEvaluator rbac, Clock clock) {
        this.actions = Objects.requireNonNull(actions, "actions");
        this.rbac = Objects.requireNonNull(rbac, "rbac");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The actor fingerprint of the request's session, or {@code null} when there is none. */
    public static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    public boolean mayWrite(HttpServletRequest request, String actionId) {
        String actor = actor(request);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        try {
            return rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), clock.instant()).outcome()
                    == AuthzOutcome.PERMITTED;
        } catch (RuntimeException notEvaluable) {
            return false;
        }
    }
}
