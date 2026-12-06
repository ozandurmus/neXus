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

import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.Key;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.View;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.WriteResult;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger: the direct syslog receiver's rate caps
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2 control 4 and section 2.1). The read
 * rides the status route's read action (the aiview persona may read it); the write is {@code security_admin} only, audited with
 * the actor and a reason of 8 to 500 characters, and can only tighten a cap (a value above its ceiling is refused, because
 * loosening needs a Product Owner decision). A lowering write answers with a plain {@code warning} and is never refused for it.
 * An error carries a closed code and a fixed sentence, never the input.
 */
@RestController
public final class EventTriggerLimitsController {

    static final String NOT_PERMITTED = EventTriggerWriteController.NOT_PERMITTED;
    static final String BODY_INVALID = EventTriggerWriteController.BODY_INVALID;

    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it."),
            Map.entry(BODY_INVALID, "The request body must hold at least one of per_source_rate_per_sec, per_source_burst, "
                    + "global_rate_per_sec, global_burst and a text reason."),
            Map.entry("LIMIT_UNKNOWN_KEY", "Only per_source_rate_per_sec, per_source_burst, global_rate_per_sec and global_burst can be set."),
            Map.entry("LIMIT_NOT_A_WHOLE_NUMBER", "The value must be a whole number."),
            Map.entry("REASON_TOO_SHORT", "The reason must be at least 8 characters."),
            Map.entry("REASON_TOO_LONG", "The reason must be at most 500 characters."),
            Map.entry("STORE_UNAVAILABLE", "The setting store is unavailable; nothing was changed."));

    private final EventIntakeReceiverLimitsService limits;
    private final EventTriggerWriteGuard guard;

    public EventTriggerLimitsController(EventIntakeReceiverLimitsService limits, EventTriggerWriteGuard guard) {
        this.limits = limits;
        this.guard = guard;
    }

    @GetMapping("/api/v2/event-trigger/receiver-limits")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ok(body(limits.read(), guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_RECEIVER_LIMITS_SET), null, null));
    }

    @PutMapping("/api/v2/event-trigger/receiver-limits")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_RECEIVER_LIMITS_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED, null, null);
        }
        if (body == null || !(body.get("reason") == null || body.get("reason") instanceof String)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID, null, null);
        }
        Map<String, Object> values = new LinkedHashMap<>(body);
        values.remove("reason");
        WriteResult result = limits.write(EventTriggerWriteGuard.actor(request), values, (String) body.get("reason"));
        if (!result.ok()) return refused(result.refusal(), result.refusedKey());
        return ok(body(result.view(), true, result.warning(), result.changed()));
    }

    private static Map<String, Object> body(View view, boolean mayWrite, String warning, Boolean changed) {
        Map<String, Object> limitsOut = new LinkedHashMap<>();
        limitsOut.put("source", view.source().name());
        for (Key key : Key.values()) {
            limitsOut.put(key.key(), view.stored() == null ? null : view.stored().get(key));
        }
        for (Key key : Key.values()) {
            limitsOut.put("effective_" + key.key(), view.effective().map(effective -> effective.get(key)).orElse(null));
        }
        Map<String, Object> ceilings = new LinkedHashMap<>();
        for (Key key : Key.values()) {
            ceilings.put(key.key(), key.ceiling());
        }
        limitsOut.put("ceilings", ceilings);
        limitsOut.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        limitsOut.put("may_write", mayWrite);
        if (changed != null) limitsOut.put("changed", changed);
        if (warning != null) limitsOut.put("warning", warning);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("limits", limitsOut);
        return out;
    }

    private static ResponseEntity<Map<String, Object>> refused(Refusal refusal, Key key) {
        return switch (refusal) {
            case LIMIT_ABOVE_CEILING -> error(HttpStatus.BAD_REQUEST, refusal.name(), key,
                    key.key() + " can be at most " + key.ceiling() + ", the value the receiver ships with: "
                            + "loosening needs a Product Owner decision.");
            case LIMIT_BELOW_MINIMUM -> error(HttpStatus.BAD_REQUEST, refusal.name(), key, key.key() + " must be at least 1.");
            case LIMIT_NOT_A_WHOLE_NUMBER -> error(HttpStatus.BAD_REQUEST, refusal.name(), key,
                    key.key() + " must be a whole number.");
            case STORE_UNAVAILABLE -> error(HttpStatus.SERVICE_UNAVAILABLE, refusal.name(), null, null);
            default -> error(HttpStatus.BAD_REQUEST, refusal.name(), null, null);
        };
    }

    private static ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.status(HttpStatus.OK).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus httpStatus, String code, Key key, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("message", message != null ? message : MESSAGES.getOrDefault(code, "The request was refused."));
        if (key != null) {
            body.put("key", key.key());
            if (Refusal.LIMIT_ABOVE_CEILING.name().equals(code)) body.put("ceiling", key.ceiling());
        }
        return ResponseEntity.status(httpStatus).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
