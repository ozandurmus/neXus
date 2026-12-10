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

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.Result;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.SilenceDays;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger: after how many silent days a source gets the informational notice (PO decision record
 * 2026-11-26 Q4; PO rule 2026-12-02 01:00). {@code GET} is the status route's read action (aiview masked) and says whether the
 * caller may write; {@code PUT} is {@code security_admin} only (never aiview, never a machine session), audited with the actor
 * and a reason of 8 to 500 characters. A value above 30 answers with a plain {@code warning} and never refuses. Nothing here
 * starts a job or touches a device. An error carries a closed code and a fixed sentence, never the input.
 */
@RestController
public final class EventTriggerSilenceController {

    static final String NOT_PERMITTED = "EVENT_TRIGGER_NOT_PERMITTED";
    static final String BODY_INVALID = "BODY_INVALID";
    private static final String STORE_UNAVAILABLE = "STORE_UNAVAILABLE";

    private static final Map<String, String> MESSAGES = Map.of(
            NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it.",
            BODY_INVALID, "The request body is not in the expected shape.",
            Refusal.SILENCE_DAYS_NOT_A_WHOLE_NUMBER.name(), "The silence day count must be a whole number of days.",
            Refusal.SILENCE_DAYS_BELOW_MINIMUM.name(), "The silence day count must be at least " + EventTriggerSilenceSettingsService.MIN_DAYS + " day.",
            Refusal.SILENCE_DAYS_ABOVE_CEILING.name(), "The silence day count must be at most " + EventTriggerSilenceSettingsService.MAX_DAYS + " days.",
            Refusal.REASON_TOO_SHORT.name(), "The reason must be at least 8 characters.",
            Refusal.REASON_TOO_LONG.name(), "The reason must be at most 500 characters.",
            STORE_UNAVAILABLE, "The setting store is unavailable; nothing was changed.");

    private final EventTriggerSilenceSettingsService settings;
    private final EventTriggerWriteGuard guard;

    public EventTriggerSilenceController(EventTriggerSilenceSettingsService settings, EventTriggerWriteGuard guard) {
        this.settings = settings;
        this.guard = guard;
    }

    @GetMapping("/api/v2/event-trigger/silence-days")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        SilenceDays silence;
        try {
            silence = settings.read();
        } catch (RuntimeException unreadable) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, STORE_UNAVAILABLE);
        }
        return ok(body(silence, guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SILENCE_SET), null, null));
    }

    @PutMapping("/api/v2/event-trigger/silence-days")
    public ResponseEntity<Map<String, Object>> set(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SILENCE_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED);
        }
        if (body == null || !body.keySet().stream().allMatch(key -> key.equals("silence_days") || key.equals("reason"))
                || !(body.get("reason") == null || body.get("reason") instanceof String)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Result result = settings.set(EventTriggerWriteGuard.actor(request), body.get("silence_days"), (String) body.get("reason"));
        if (!result.ok()) {
            return error(result.refusal() == Refusal.STORE_UNAVAILABLE ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST,
                    result.refusal().name());
        }
        return ok(body(result.silence(), true, result.changed(), result.warning()));
    }

    private static Map<String, Object> body(SilenceDays silence, boolean mayWrite, Boolean changed, String warning) {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("silence_days", silence.days());
        inner.put("default", EventTriggerSilenceSettingsService.DEFAULT_DAYS);
        inner.put("min", EventTriggerSilenceSettingsService.MIN_DAYS);
        inner.put("max", EventTriggerSilenceSettingsService.MAX_DAYS);
        inner.put("warn_above", EventTriggerSilenceSettingsService.WARN_ABOVE_DAYS);
        inner.put("source", silence.source().name());
        inner.put("updated_at", silence.updatedAt() == null ? null : silence.updatedAt().toString());
        inner.put("may_write", mayWrite);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("silence_setting", inner);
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
