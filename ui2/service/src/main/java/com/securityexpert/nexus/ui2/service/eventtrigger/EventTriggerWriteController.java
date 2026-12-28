package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.UnaryOperator;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.Result;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService.Outcome;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Operations &gt; Event trigger writes ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} sections 2 and
 * 2.1): the receiver's transport and port, the enrolled sources and the kill switch. Every route is
 * {@code security_admin} only (never aiview, never a machine session), audited with the actor and a reason of 8 to 500
 * characters, and starts nothing: a stored setting only changes what the receiver listens on, and receiving an event only
 * records and counts it. An error carries a closed code and a fixed sentence, never the input.
 */
@RestController
public final class EventTriggerWriteController {

    static final String NOT_PERMITTED = "EVENT_TRIGGER_NOT_PERMITTED";
    static final String BODY_INVALID = "BODY_INVALID";

    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(NOT_PERMITTED, "Changing the event trigger needs the Security Admin role; the aiview persona never changes it."),
            Map.entry(BODY_INVALID, "The request body is not in the expected shape."),
            Map.entry("TRANSPORT_MISSING", "A transport is required: UDP, TCP or NONE."),
            Map.entry("TRANSPORT_NOT_ALLOWED", "The transport must be UDP, TCP or NONE."),
            Map.entry("PORT_MISSING", "A port is required for UDP or TCP."),
            Map.entry("PORT_NOT_A_NUMBER", "The port must be a whole number."),
            Map.entry("PORT_OUT_OF_RANGE", "The port must be between 1 and 65535."),
            Map.entry("REASON_TOO_SHORT", "The reason must be at least 8 characters."),
            Map.entry("REASON_TOO_LONG", "The reason must be at most 500 characters."),
            Map.entry("SOURCE_ID_INVALID", "The source id must be an opaque id of letters, digits and . _ : - and never an address."),
            Map.entry("VENDOR_INVALID", "The vendor must be CHECK_POINT, PALO_ALTO, PANORAMA, FORTIGATE, FORTIMANAGER or CISCO_ASA."),
            Map.entry("SOURCE_ADDRESS_INVALID", "The source address must be one IPv4 or IPv6 host address."),
            Map.entry("DOMAIN_LABEL_INVALID", "The domain label must be at most 128 characters without control characters."),
            Map.entry("SOURCE_ID_DUPLICATE", "A source with this id is already enrolled."),
            Map.entry("SOURCE_ADDRESS_DUPLICATE", "A source with this address is already enrolled."),
            Map.entry("SOURCE_NOT_FOUND", "No such source is enrolled."),
            Map.entry("BINDING_NEEDS_CHECK_POINT_SOURCE", "Only a Check Point source can name a management server."),
            Map.entry("DOMAIN_NEEDS_MANAGER", "A domain can only be named together with its management server."),
            Map.entry("MANAGER_UNKNOWN", "The management server is not an enrolled Check Point manager of the policy sources."),
            Map.entry("MANAGER_DOMAIN_UNKNOWN", "No policy of that domain is stored for this management server."),
            Map.entry("UNKNOWN_SETTING", "No kill-switch setting exists for this level and key."),
            Map.entry("STORE_UNAVAILABLE", "The setting store is unavailable; nothing was changed."));

    private final EventIntakeReceiverService receivers;
    private final EventTriggerSettingsService settings;
    private final EventTriggerStatusService status;
    private final EventTriggerWriteGuard guard;

    public EventTriggerWriteController(EventIntakeReceiverService receivers, EventTriggerSettingsService settings,
            EventTriggerStatusService status, EventTriggerWriteGuard guard) {
        this.receivers = receivers;
        this.settings = settings;
        this.status = status;
        this.guard = guard;
    }

    @PutMapping("/api/v2/event-trigger/receiver")
    public ResponseEntity<Map<String, Object>> setReceiver(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_RECEIVER_SET)) return notPermitted();
        if (body == null || !textOrAbsent(body.get("transport")) || !textOrAbsent(body.get("reason"))) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Result<EventIntakeReceiverService.StoredListener> result = receivers.setListener(
                EventTriggerWriteGuard.actor(request), (String) body.get("transport"), body.get("port"), (String) body.get("reason"));
        if (!result.ok()) return refused(result.refusal());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("receiver", status.receiver(true));
        return ok(HttpStatus.OK, out);
    }

    @PostMapping("/api/v2/event-trigger/sources")
    public ResponseEntity<Map<String, Object>> addSource(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SOURCE_ADD)) return notPermitted();
        if (body == null || !textOrAbsent(body.get("sourceId")) || !textOrAbsent(body.get("sourceAddress"))
                || !textOrAbsent(body.get("vendor")) || !textOrAbsent(body.get("domainLabel")) || !textOrAbsent(body.get("reason"))
                || !textOrAbsent(body.get("managerId")) || !textOrAbsent(body.get("managerDomainRef"))) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        String sourceId = (String) body.get("sourceId");
        Result<EventIntakeReceiverService.StoredSource> result = receivers.addSource(EventTriggerWriteGuard.actor(request),
                sourceId, (String) body.get("vendor"), (String) body.get("sourceAddress"), (String) body.get("domainLabel"),
                (String) body.get("reason"), (String) body.get("managerId"), (String) body.get("managerDomainRef"));
        if (!result.ok()) return refused(result.refusal());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", status.sourceRow(sourceId, false).orElse(null));
        return ok(HttpStatus.CREATED, out);
    }

    /** Sets or clears (no {@code managerId}) the management server, and optionally its domain, that a source's events re-read. */
    @PostMapping("/api/v2/event-trigger/sources/{sourceId}/binding")
    public ResponseEntity<Map<String, Object>> bindSource(@PathVariable String sourceId,
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SOURCE_ADD)) return notPermitted();
        if (body == null || !textOrAbsent(body.get("managerId")) || !textOrAbsent(body.get("managerDomainRef"))
                || !textOrAbsent(body.get("reason"))) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Result<Boolean> result = receivers.bindSource(EventTriggerWriteGuard.actor(request), sourceId,
                (String) body.get("managerId"), (String) body.get("managerDomainRef"), (String) body.get("reason"));
        if (!result.ok()) return refused(result.refusal());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bound", result.value());
        return ok(HttpStatus.OK, out);
    }

    @PostMapping("/api/v2/event-trigger/sources/{sourceId}/remove")
    public ResponseEntity<Map<String, Object>> removeSource(@PathVariable String sourceId,
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_SOURCE_REMOVE)) return notPermitted();
        if (body == null || !textOrAbsent(body.get("reason"))) return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        Result<Boolean> result = receivers.removeSource(EventTriggerWriteGuard.actor(request), sourceId, (String) body.get("reason"));
        if (!result.ok()) return refused(result.refusal());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("removed", true);
        return ok(HttpStatus.OK, out);
    }

    @PutMapping("/api/v2/event-trigger/kill-switch")
    public ResponseEntity<Map<String, Object>> setKillSwitch(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        if (!guard.mayWrite(request, ActionRegistry.EVENT_TRIGGER_KILL_SWITCH_SET)) return notPermitted();
        if (body == null || !textOrAbsent(body.get("level")) || !textOrAbsent(body.get("key"))
                || !textOrAbsent(body.get("reason")) || !(body.get("enabled") instanceof Boolean enabled)) {
            return error(HttpStatus.BAD_REQUEST, BODY_INVALID);
        }
        Outcome outcome = settings.set(EventTriggerWriteGuard.actor(request), (String) body.get("level"), (String) body.get("key"),
                enabled, (String) body.get("reason"));
        if (!outcome.isChanged()) {
            return switch (outcome.refusal()) {
                case NOT_SECURITY_ADMIN -> notPermitted();
                case REASON_TOO_SHORT -> error(HttpStatus.BAD_REQUEST, "REASON_TOO_SHORT");
                case REASON_TOO_LONG -> error(HttpStatus.BAD_REQUEST, "REASON_TOO_LONG");
                case UNKNOWN_SETTING -> error(HttpStatus.NOT_FOUND, "UNKNOWN_SETTING");
                case STORE_UNAVAILABLE -> error(HttpStatus.SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE");
            };
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("killSwitch", EventTriggerKillSwitchSummarizer.summarize(settings.load(), UnaryOperator.identity(), status.enrolledSourceIds()));
        return ok(HttpStatus.OK, out);
    }

    private static boolean textOrAbsent(Object value) {
        return value == null || value instanceof String;
    }

    private static ResponseEntity<Map<String, Object>> refused(Refusal refusal) {
        HttpStatus httpStatus = switch (refusal) {
            case SOURCE_ID_DUPLICATE, SOURCE_ADDRESS_DUPLICATE -> HttpStatus.CONFLICT;
            case SOURCE_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case STORE_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            default -> HttpStatus.BAD_REQUEST;
        };
        return error(httpStatus, refusal.name());
    }

    private static ResponseEntity<Map<String, Object>> notPermitted() {
        return error(HttpStatus.FORBIDDEN, NOT_PERMITTED);
    }

    private static ResponseEntity<Map<String, Object>> ok(HttpStatus httpStatus, Map<String, Object> body) {
        return ResponseEntity.status(httpStatus).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus httpStatus, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("message", MESSAGES.getOrDefault(code, "The request was refused."));
        return ResponseEntity.status(httpStatus).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
