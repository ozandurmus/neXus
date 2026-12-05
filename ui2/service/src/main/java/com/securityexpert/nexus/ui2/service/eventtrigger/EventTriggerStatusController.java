package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Operations &gt; Event trigger: one read-only route that tells the operator whether the policy-change event trigger may
 * start a collection (kill switch), how each event source is alive, and the per-unit trigger state
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7; PO record 2026-11-26 Q4, Q6 safeguard 4). It sits under
 * the system-log read action like Device health (operator and above, aiview included). The service projects the body
 * itself: for the aiview persona (replay viewer) units go out by pseudonym and event sources by keyed token, with no
 * address, emitter key or key id. The route starts nothing and writes nothing.
 */
@RestController
public final class EventTriggerStatusController {
    private final EventTriggerStatusService service;

    public EventTriggerStatusController(EventTriggerStatusService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/event-trigger/status")
    public ResponseEntity<EventTriggerStatusResponse> status(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.status(masked));
    }
}
