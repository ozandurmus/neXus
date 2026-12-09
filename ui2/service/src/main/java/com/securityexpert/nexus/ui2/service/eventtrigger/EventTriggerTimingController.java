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

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.Key;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.View;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.WriteResult;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger: the timing of event-triggered collection (backup blackout, pre-window guard, debounce, cooldown and
 * hourly caps; PO rule 2026-12-02 01:00, PO decision record 2026-11-26 Q6 safeguards 2 to 4). The read rides the status route's read
 * action (the aiview persona may read it); the write is {@code security_admin} only, audited with the actor and a reason of 8 to 500
 * characters, and can only make a value stricter (a value on the loosening side of the shipped one is refused with
 * {@code TIMING_LOOSENING_NEEDS_PO}, because loosening needs a Product Owner decision). A stricter write answers with a plain
 * {@code warning} and is never refused for it. An error carries a closed code and a fixed sentence, never the input.
 *
 * <p>The write body carries any subset of the eight keys and a text {@code reason}; {@code "default": true} instead of keys writes
 * the shipped values back. Keys left out keep their value.</p>
 */
@RestController
public final class EventTriggerTimingController {

    static final String NOT_PERMITTED = EventTriggerWriteController.NOT_PERMITTED;
    static final String BODY_INVALID = EventTriggerWriteController.BODY_INVALID;

    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it."),
            Map.entry(BODY_INVALID, "The request body must hold at least one of the eight timing keys (or \"default\": true) and a text reason."),
            Map.entry("TIMING_UNKNOWN_KEY", "Only the eight timing keys can be set."),
            Map.entry("TIMING_NOT_A_WHOLE_NUMBER", "The value must be a whole number."),
            Map.entry("REASON_TOO_SHORT", "The reason must be at least 8 characters."),
            Map.entry("REASON_TOO_LONG", "The reason must be at most 500 characters."),
            Map.entry("TIMING_FLEET_CAP_BELOW_UNIT_CAP", "The fleet-wide hourly cap cannot be below the per-unit hourly cap."),
            Map.entry("STORE_UNAVAILABLE", "The setting store is unavailable; nothing was changed."));

    private final EventTriggerTimingService timing;
    private final EventTriggerWriteGuard guard;

    public EventTriggerTimingController(EventTriggerTimingService timing, EventTriggerWriteGuard guard) {
        this.timing = timing;
        this.guard = guard;
    }

    @GetMapping("/api/v2/event-trigger/timing")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ok(body(timing.read(), guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_TIMING_SET), null, null));
    }

    @PutMapping("/api/v2/event-trigger/timing")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_TIMING_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED, null, null);
        }
        if (body == null || !(body.get("reason") == null || body.get("reason") instanceof String)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID, null, null);
        }
        Map<String, Object> values = new LinkedHashMap<>(body);
        values.remove("reason");
        String actor = EventTriggerWriteGuard.actor(request);
        String reason = (String) body.get("reason");
        WriteResult result;
        if (values.containsKey("default")) {
            // "default": true is the whole body (besides the reason); it cannot be mixed with keys or be false.
            if (values.size() != 1 || !Boolean.TRUE.equals(values.get("default"))) return error(HttpStatus.BAD_REQUEST, BODY_INVALID, null, null);
            result = timing.useShippedValues(actor, reason);
        } else {
            result = timing.write(actor, values, reason);
        }
        if (!result.ok()) return refused(result.refusal(), result.refusedKey());
        return ok(body(result.view(), true, result.warning(), result.changed()));
    }

    private static Map<String, Object> body(View view, boolean mayWrite, String warning, Boolean changed) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", view.source().name());
        EventTriggerTiming inForce = view.timing();
        Map<String, Object> settings = new LinkedHashMap<>();
        for (Key key : Key.values()) {
            Map<String, Object> one = new LinkedHashMap<>();
            Integer value = inForce == null ? null : key.get(inForce);
            one.put("value", value);
            one.put("shipped", key.shipped());
            one.put("min", key.min());
            one.put("max", key.max());
            one.put("unit", key.unit());
            one.put("stricter", key.direction() == EventTriggerTimingService.Direction.LOWER_IS_STRICTER ? "LOWER" : "HIGHER");
            one.put("source", value == null ? "UNKNOWN" : (value == key.shipped() ? "DEFAULT" : "SETTING"));
            settings.put(key.key(), one);
        }
        out.put("settings", settings);
        out.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        out.put("may_write", mayWrite);
        if (changed != null) out.put("changed", changed);
        if (warning != null) out.put("warning", warning);
        Map<String, Object> wrapped = new LinkedHashMap<>();
        wrapped.put("timing", out);
        return wrapped;
    }

    private static ResponseEntity<Map<String, Object>> refused(Refusal refusal, Key key) {
        return switch (refusal) {
            case NOT_SECURITY_ADMIN -> error(HttpStatus.FORBIDDEN, NOT_PERMITTED, null, null);
            case TIMING_LOOSENING_NEEDS_PO -> error(HttpStatus.BAD_REQUEST, refusal.name(), key,
                    key.key() + " cannot be set looser than the shipped value " + key.shipped() + ": loosening needs a Product Owner decision.");
            case TIMING_OUT_OF_BOUNDS -> error(HttpStatus.BAD_REQUEST, refusal.name(), key,
                    key.key() + " must be from " + key.min() + " to " + key.max() + " (" + key.unit() + ").");
            case TIMING_NOT_A_WHOLE_NUMBER -> error(HttpStatus.BAD_REQUEST, refusal.name(), key, key.key() + " must be a whole number.");
            case STORE_UNAVAILABLE -> error(HttpStatus.SERVICE_UNAVAILABLE, refusal.name(), null, null);
            default -> error(HttpStatus.BAD_REQUEST, refusal.name(), key, null);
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
            if (Refusal.TIMING_LOOSENING_NEEDS_PO.name().equals(code)) body.put("shipped", key.shipped());
        }
        return ResponseEntity.status(httpStatus).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
