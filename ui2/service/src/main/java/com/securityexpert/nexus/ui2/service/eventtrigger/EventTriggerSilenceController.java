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
 * Operations &gt; Event trigger: after how many silent days a source gets the informational notice, and the two liveness windows of
 * an event source (relay heartbeat window, reconnect grace; V386) and the DEGRADED lookback (V389) (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00).
 * {@code GET} is the status route's read action (aiview masked; the numbers are not secret) and says whether the caller may write;
 * when the stored setting cannot be read it answers the shipped defaults with {@code source = DEFAULT_UNREADABLE} instead of
 * guessing silently. {@code PUT} is {@code security_admin} only (never aiview, never a machine session), audited with the actor
 * and a reason of 8 to 500 characters; a number the body leaves out stays as stored. A value above a warning line answers with a
 * plain {@code warning} and never refuses. Nothing here
 * starts a job or touches a device. An error carries a closed code and a fixed sentence, never the input.
 */
@RestController
public final class EventTriggerSilenceController {

    static final String NOT_PERMITTED = "EVENT_TRIGGER_NOT_PERMITTED";
    static final String BODY_INVALID = "BODY_INVALID";
    private static final String STORE_UNAVAILABLE = "STORE_UNAVAILABLE";

    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it."),
            Map.entry(BODY_INVALID, "The request body is not in the expected shape."),
            Map.entry(Refusal.SILENCE_DAYS_NOT_A_WHOLE_NUMBER.name(), "The silence day count must be a whole number of days."),
            Map.entry(Refusal.SILENCE_DAYS_BELOW_MINIMUM.name(), "The silence day count must be at least " + EventTriggerSilenceSettingsService.MIN_DAYS + " day."),
            Map.entry(Refusal.SILENCE_DAYS_ABOVE_CEILING.name(), "The silence day count must be at most " + EventTriggerSilenceSettingsService.MAX_DAYS + " days."),
            Map.entry(Refusal.NO_SETTING_GIVEN.name(), "Name at least one of the silence day count, the heartbeat window, the reconnect grace or the degraded lookback."),
            Map.entry(Refusal.HEARTBEAT_WINDOW_NOT_A_WHOLE_NUMBER.name(), "The heartbeat window must be a whole number of minutes."),
            Map.entry(Refusal.HEARTBEAT_WINDOW_BELOW_MINIMUM.name(), "The heartbeat window must be at least " + EventTriggerSilenceSettingsService.MIN_HEARTBEAT_MINUTES + " minutes."),
            Map.entry(Refusal.HEARTBEAT_WINDOW_ABOVE_CEILING.name(), "The heartbeat window must be at most " + EventTriggerSilenceSettingsService.MAX_HEARTBEAT_MINUTES + " minutes."),
            Map.entry(Refusal.RECONNECT_GRACE_NOT_A_WHOLE_NUMBER.name(), "The reconnect grace must be a whole number of minutes."),
            Map.entry(Refusal.RECONNECT_GRACE_BELOW_MINIMUM.name(), "The reconnect grace must be at least " + EventTriggerSilenceSettingsService.MIN_GRACE_MINUTES + " minute."),
            Map.entry(Refusal.RECONNECT_GRACE_ABOVE_CEILING.name(), "The reconnect grace must be at most " + EventTriggerSilenceSettingsService.MAX_GRACE_MINUTES + " minutes."),
            Map.entry(Refusal.DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER.name(), "The degraded lookback must be a whole number of days."),
            Map.entry(Refusal.DEGRADED_LOOKBACK_BELOW_MINIMUM.name(), "The degraded lookback must be at least " + EventTriggerSilenceSettingsService.MIN_LOOKBACK_DAYS + " day."),
            Map.entry(Refusal.DEGRADED_LOOKBACK_ABOVE_CEILING.name(), "The degraded lookback must be at most " + EventTriggerSilenceSettingsService.MAX_LOOKBACK_DAYS + " days."),
            Map.entry(Refusal.REASON_TOO_SHORT.name(), "The reason must be at least 8 characters."),
            Map.entry(Refusal.REASON_TOO_LONG.name(), "The reason must be at most 500 characters."),
            Map.entry(STORE_UNAVAILABLE, "The setting store is unavailable; nothing was changed."));

    private static final java.util.Set<String> SETTING_KEYS = java.util.Set.of("silence_days", "heartbeat_window_minutes", "reconnect_grace_minutes", "degraded_lookback_days");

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
            // The status read uses the shipped defaults when the setting cannot be read; the screen says so (source DEFAULT_UNREADABLE).
            silence = SilenceDays.unreadableDefault();
        }
        return ok(body(silence, settings.degradedLookbackOf(silence), guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SILENCE_SET), null, null));
    }

    @PutMapping("/api/v2/event-trigger/silence-days")
    public ResponseEntity<Map<String, Object>> set(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SILENCE_SET)) {
            return error(HttpStatus.FORBIDDEN, NOT_PERMITTED);
        }
        if (body == null || !body.keySet().stream().allMatch(key -> SETTING_KEYS.contains(key) || key.equals("reason"))
                || !(body.get("reason") == null || body.get("reason") instanceof String)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Result result = settings.set(EventTriggerWriteGuard.actor(request), input(body, "silence_days"),
                input(body, "heartbeat_window_minutes"), input(body, "reconnect_grace_minutes"), input(body, "degraded_lookback_days"),
                (String) body.get("reason"));
        if (!result.ok()) {
            return error(result.refusal() == Refusal.STORE_UNAVAILABLE ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST,
                    result.refusal().name());
        }
        return ok(body(result.silence(), settings.degradedLookbackOf(result.silence()), true, result.changed(), result.warning()));
    }

    /** A number the body names (even as null, which is then refused), or {@link EventTriggerSilenceSettingsService#ABSENT}. */
    private static Object input(Map<String, Object> body, String key) {
        return body.containsKey(key) ? body.get(key) : EventTriggerSilenceSettingsService.ABSENT;
    }

    private static Map<String, Object> body(SilenceDays silence, EffectiveDegradedLookback lookback, boolean mayWrite, Boolean changed, String warning) {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("silence_days", silence.days());
        inner.put("default", EventTriggerSilenceSettingsService.DEFAULT_DAYS);
        inner.put("min", EventTriggerSilenceSettingsService.MIN_DAYS);
        inner.put("max", EventTriggerSilenceSettingsService.MAX_DAYS);
        inner.put("warn_above", EventTriggerSilenceSettingsService.WARN_ABOVE_DAYS);
        inner.put("heartbeat_window_minutes", silence.heartbeatWindowMinutes());
        inner.put("heartbeat_window_default", EventTriggerSilenceSettingsService.DEFAULT_HEARTBEAT_MINUTES);
        inner.put("heartbeat_window_min", EventTriggerSilenceSettingsService.MIN_HEARTBEAT_MINUTES);
        inner.put("heartbeat_window_max", EventTriggerSilenceSettingsService.MAX_HEARTBEAT_MINUTES);
        inner.put("heartbeat_window_warn_above", EventTriggerSilenceSettingsService.WARN_ABOVE_HEARTBEAT_MINUTES);
        inner.put("reconnect_grace_minutes", silence.reconnectGraceMinutes());
        inner.put("reconnect_grace_default", EventTriggerSilenceSettingsService.DEFAULT_GRACE_MINUTES);
        inner.put("reconnect_grace_min", EventTriggerSilenceSettingsService.MIN_GRACE_MINUTES);
        inner.put("reconnect_grace_max", EventTriggerSilenceSettingsService.MAX_GRACE_MINUTES);
        inner.put("reconnect_grace_warn_above", EventTriggerSilenceSettingsService.WARN_ABOVE_GRACE_MINUTES);
        inner.put("degraded_lookback_days", silence.degradedLookbackDays());
        inner.put("degraded_lookback_default", EventTriggerSilenceSettingsService.DEFAULT_LOOKBACK_DAYS);
        inner.put("degraded_lookback_min", EventTriggerSilenceSettingsService.MIN_LOOKBACK_DAYS);
        inner.put("degraded_lookback_max", EventTriggerSilenceSettingsService.MAX_LOOKBACK_DAYS);
        // What the status read really uses: the stored days cut to the counter retention in force.
        inner.put("degraded_lookback_effective_days", lookback.days());
        inner.put("degraded_lookback_limited_by_retention", lookback.limitedByRetention());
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
