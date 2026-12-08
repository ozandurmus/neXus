package com.securityexpert.nexus.ui2.service.changes;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedResponse;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

import jakarta.servlet.http.HttpServletRequest;

/**
 * {@code GET /api/v2/changes/feed}: Operations > Change feed. Gated like Policy > Changes ({@code policy_read}); the
 * two sources parsed from stored system logs are shown only to a session that also holds {@code system_log_read}
 * (otherwise the coverage says NOT_PERMITTED). The aiview persona gets the masked projection, applied by the service.
 * The body also carries {@code event_trigger_summary} ({@code enabled}, {@code halted}, {@code active_sources_count};
 * module structure step 2), identity-free, null where the server could not read it.
 */
@RestController
public final class ChangeFeedController {
    private final ChangeFeedService feed;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;
    private final EventTriggerStatusService eventTrigger;

    public ChangeFeedController(ChangeFeedService feed, ActionRegistry actions, RbacEvaluator rbac) {
        this(feed, actions, rbac, null);
    }

    @Autowired
    public ChangeFeedController(ChangeFeedService feed, ActionRegistry actions, RbacEvaluator rbac,
            EventTriggerStatusService eventTrigger) {
        this.feed = feed;
        this.actions = actions;
        this.rbac = rbac;
        this.eventTrigger = eventTrigger;
    }

    @GetMapping("/api/v2/changes/feed")
    public ResponseEntity<ChangeFeedResponse> feed(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(defaultValue = "") String kinds, @RequestParam(defaultValue = "") String vendor,
            @RequestParam(defaultValue = "") String device, @RequestParam(defaultValue = "") String cursor,
            @RequestParam(defaultValue = "0") int limit, @RequestParam(defaultValue = "") String actor,
            HttpServletRequest request) {
        var query = new ChangeFeedService.Request(from, to, kinds, vendor, device, cursor, limit, actor);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        var permissions = new ChangeFeedService.Permissions(mayReadSystemLogs(request));
        ChangeFeedResponse page = feed.feed(query, masked, permissions);
        // Module structure step 2 (contract section 4.5 item 3): the intake badge rides on the feed, identity-free, so
        // the policy module never calls the event-trigger route (system_log_read, which policy_engineer lacks).
        java.util.Map<String, Object> body = new LinkedHashMap<>(page.body());
        body.put("event_trigger_summary", eventTrigger == null ? unknownSummary() : eventTrigger.changeFeedSummary());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new ChangeFeedResponse(page.masked(), body));
    }

    private static java.util.Map<String, Object> unknownSummary() {
        java.util.Map<String, Object> out = new LinkedHashMap<>();
        out.put("enabled", null);
        out.put("halted", null);
        out.put("active_sources_count", null);
        return out;
    }

    /** The caller holds system_log_read (operator and above, and the aiview persona), so the stored-log sources may be read. */
    boolean mayReadSystemLogs(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null) return false;
        return rbac.evaluateAny(actor, actions.find(ActionRegistry.SYSTEM_LOG_READ).orElseThrow().requiredRoleTokens(),
                Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    @ExceptionHandler(ChangeFeedService.RefusedException.class)
    public ResponseEntity<Map<String, Object>> refused(ChangeFeedService.RefusedException refused) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refused.refusal.code());
        body.put("error", refused.refusal.code());
        body.put("message", refused.refusal.message());
        return ResponseEntity.status(refused.refusal.status()).cacheControl(CacheControl.noStore()).body(body);
    }
}
