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

import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Result;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Retention;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger: how long the hourly receiver counters are kept (PO rule 2026-12-02 01:00). {@code GET} is the
 * status route's read action (aiview masked) and says whether the caller may write; {@code PUT} is {@code security_admin} only
 * (never aiview, never a machine session), audited with the actor and a reason of 8 to 500 characters. Lowering the value
 * answers with a plain {@code warning} and never refuses. Nothing here starts a job or touches a device. An error carries a
 * closed code and a fixed sentence, never the input.
 */
@RestController
public final class EventIntakeCounterRetentionController {

    static final String NOT_PERMITTED = "EVENT_TRIGGER_NOT_PERMITTED";
    static final String BODY_INVALID = "BODY_INVALID";
    private static final String STORE_UNAVAILABLE = "STORE_UNAVAILABLE";

    private static final Map<String, String> MESSAGES = Map.of(
            NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it.",
            BODY_INVALID, "The request body is not in the expected shape.",
            Refusal.RETENTION_NOT_A_WHOLE_NUMBER.name(), "The retention must be a whole number of days.",
            Refusal.RETENTION_BELOW_MINIMUM.name(), "The retention must be at least " + EventIntakeCounterSettingsService.MIN_DAYS
                    + " days: the 14-day pilot record needs 14 days of counters.",
            Refusal.RETENTION_ABOVE_CEILING.name(), "The retention must be at most " + EventIntakeCounterSettingsService.MAX_DAYS
                    + " days; a longer history needs a Product Owner decision.",
            Refusal.REASON_TOO_SHORT.name(), "The reason must be at least 8 characters.",
            Refusal.REASON_TOO_LONG.name(), "The reason must be at most 500 characters.",
            STORE_UNAVAILABLE, "The setting store is unavailable; nothing was changed.");

    private final EventIntakeCounterSettingsService settings;
    private final EventTriggerWriteGuard guard;

    public EventIntakeCounterRetentionController(EventIntakeCounterSettingsService settings, EventTriggerWriteGuard guard) {
        this.settings = settings;
        this.guard = guard;
    }

    @GetMapping("/api/v2/event-trigger/counter-retention")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        Retention retention;
        try {
            retention = settings.read();
        } catch (RuntimeException unreadable) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, STORE_UNAVAILABLE);
        }
        return ok(body(retention, guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_COUNTER_RETENTION_SET), null, null));
    }

    @PutMapping("/api/v2/event-trigger/counter-retention")
    public ResponseEntity<Map<String, Object>> set(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_COUNTER_RETENTION_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED);
        }
        if (body == null || !body.keySet().stream().allMatch(key -> key.equals("days") || key.equals("reason"))
                || !(body.get("reason") == null || body.get("reason") instanceof String)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Result result = settings.set(EventTriggerWriteGuard.actor(request), body.get("days"), (String) body.get("reason"));
        if (!result.ok()) {
            return error(result.refusal() == Refusal.STORE_UNAVAILABLE ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST,
                    result.refusal().name());
        }
        return ok(body(result.retention(), true, result.changed(), result.warning()));
    }

    private static Map<String, Object> body(Retention retention, boolean mayWrite, Boolean changed, String warning) {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("days", retention.days());
        inner.put("default", EventIntakeCounterSettingsService.DEFAULT_DAYS);
        inner.put("min", EventIntakeCounterSettingsService.MIN_DAYS);
        inner.put("max", EventIntakeCounterSettingsService.MAX_DAYS);
        inner.put("source", retention.source().name());
        inner.put("updated_at", retention.updatedAt() == null ? null : retention.updatedAt().toString());
        inner.put("may_write", mayWrite);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("counter_retention", inner);
        if (changed != null) out.put("changed", changed);
        if (warning != null) out.put("warning", warning);
        return out;
    }

    private static ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("message", MESSAGES.getOrDefault(code, "The request was refused."));
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
