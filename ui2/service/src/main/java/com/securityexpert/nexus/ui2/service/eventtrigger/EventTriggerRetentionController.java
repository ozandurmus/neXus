package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService.Effective;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService.Outcome;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger: how many days the durable direct-syslog events and idle scopes are kept (PO rule 2026-12-02:
 * retention days are settings; the design's 90 days is the ceiling). {@code GET} sits under the status route's read action
 * (operator and above, aiview masked: the answer holds only a day count and a time); {@code PUT} is {@code security_admin} only,
 * never the aiview persona, audited with the actor and a reason of 8 to 500 characters. Lowering the window carries a plain
 * {@code warning} and is never refused. An error carries a closed code and a fixed sentence, never the input. Nothing here starts
 * a collection or sends a device command.
 */
@RestController
public final class EventTriggerRetentionController {

    static final String NOT_PERMITTED = "EVENT_TRIGGER_NOT_PERMITTED";
    static final String BODY_INVALID = "BODY_INVALID";
    static final String STORE_UNAVAILABLE = "STORE_UNAVAILABLE";

    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(NOT_PERMITTED, "Changing the event retention needs the Security Admin role; the aiview persona never changes it."),
            Map.entry(BODY_INVALID, "The request body is not in the expected shape."),
            Map.entry("RETENTION_NOT_A_WHOLE_NUMBER", "The number of days must be a whole number."),
            Map.entry("RETENTION_BELOW_MINIMUM", "The number of days must be at least 2."),
            Map.entry("RETENTION_ABOVE_CEILING", "The number of days must be at most 90; a longer window needs a Product Owner decision."),
            Map.entry("REASON_TOO_SHORT", "The reason must be at least 8 characters."),
            Map.entry("REASON_TOO_LONG", "The reason must be at most 500 characters."),
            Map.entry(STORE_UNAVAILABLE, "The setting store is unavailable; nothing was changed."));

    private final EventIntakeRetentionSettingsService settings;
    private final EventTriggerWriteGuard guard;

    public EventTriggerRetentionController(EventIntakeRetentionSettingsService settings, EventTriggerWriteGuard guard) {
        this.settings = settings;
        this.guard = guard;
    }

    @GetMapping("/api/v2/event-trigger/event-retention")
    public ResponseEntity<Map<String, Object>> get(HttpServletRequest request) {
        boolean mayWrite = !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_RETENTION_SET);
        Effective effective;
        try {
            effective = settings.read();
        } catch (RuntimeException unreadable) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, STORE_UNAVAILABLE);
        }
        return ok(Map.of("event_retention", view(effective, mayWrite)));
    }

    @PutMapping("/api/v2/event-trigger/event-retention")
    public ResponseEntity<Map<String, Object>> set(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_RETENTION_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED);
        }
        if (body == null || !body.containsKey("days") || !(body.get("reason") == null || body.get("reason") instanceof String)
                || !body.keySet().stream().allMatch(key -> key.equals("days") || key.equals("reason"))) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Outcome outcome = settings.set(EventTriggerWriteGuard.actor(request), body.get("days"), (String) body.get("reason"));
        if (!outcome.ok()) {
            return error(outcome.refusal() == EventIntakeRetentionSettingsService.Refusal.STORE_UNAVAILABLE
                    ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST, outcome.refusal().name());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("event_retention", view(outcome.value(), true));
        out.put("changed", outcome.changed());
        if (outcome.warning() != null) {
            out.put("warning", outcome.warning());
        }
        return ok(out);
    }

    private static Map<String, Object> view(Effective effective, boolean mayWrite) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("days", effective.days());
        view.put("default", EventIntakeRetentionSettingsService.DEFAULT_DAYS);
        view.put("min", EventIntakeRetentionSettingsService.MIN_DAYS);
        view.put("max", EventIntakeRetentionSettingsService.MAX_DAYS);
        view.put("source", effective.stored() ? "STORED" : "DEFAULT");
        view.put("updated_at", effective.updatedAt() == null ? null : effective.updatedAt().toString());
        view.put("may_write", mayWrite);
        return view;
    }

    private static ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus httpStatus, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("message", MESSAGES.getOrDefault(code, "The request was refused."));
        return ResponseEntity.status(httpStatus).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
