package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The write routes' own checks, behind the gate chain's: only a security_admin session that is not the aiview persona writes;
 * every refusal is a closed code with a fixed sentence that never echoes the input; a successful write is audited with the
 * actor and shows in the answer.
 */
class EventTriggerWriteControllerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String MARKER = "SECRET-MARKER-91";
    private static final String REASON = "pilot gateway intake";

    /** The kill-switch rows in memory: GLOBAL and CHECK_POINT exist, as the migration seeds them. */
    private static final class SettingsStore implements EventTriggerSettingsStore {
        final List<Row> rows = new ArrayList<>(List.of(
                new Row("GLOBAL", "GLOBAL", false, "Seeded OFF: fail-closed default", "migration:V291", Instant.EPOCH),
                new Row("VENDOR", "CHECK_POINT", false, "Seeded OFF: fail-closed default", "migration:V291", Instant.EPOCH)));
        final List<String> updates = new ArrayList<>();
        boolean failing;

        @Override
        public List<Row> readAll() {
            return List.copyOf(rows);
        }

        @Override
        public Optional<Row> update(String actor, String level, String key, boolean enabled, String reason) {
            if (failing) throw new IllegalStateException("db down");
            updates.add(actor + "|" + level + "|" + key + "|" + enabled + "|" + reason);
            for (int i = 0; i < rows.size(); i++) {
                if (rows.get(i).level().equals(level) && rows.get(i).key().equals(key)) {
                    Row changed = new Row(level, key, enabled, reason, actor, Instant.EPOCH);
                    rows.set(i, changed);
                    return Optional.of(changed);
                }
            }
            return Optional.empty();
        }
    }

    private final InMemoryEventIntakeReceiverStore receiverStore = new InMemoryEventIntakeReceiverStore();
    private final SettingsStore settingsStore = new SettingsStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new ArrayList<>();

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private EventTriggerWriteController controller(boolean securityAdmin) {
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                securityAdmin && ((Set<?>) call.getArgument(1)).contains(RoleToken.SECURITY_ADMIN) ? permitted : denied);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        var receivers = new EventIntakeReceiverService(receiverStore, runtime);
        var settings = new EventTriggerSettingsService(settingsStore, actor -> securityAdmin);
        var statusSource = new DirectSyslogEventTriggerStatusSource(receivers, CLOCK);
        var status = new EventTriggerStatusService(settings::load, statusSource, new TopologyNamePseudonymizer(new byte[32]), CLOCK);
        return new EventTriggerWriteController(receivers, settings, status, new EventTriggerWriteGuard(new ActionRegistry(), rbac, CLOCK));
    }

    private static MockHttpServletRequest request(boolean aiview, boolean signedIn) {
        var request = new MockHttpServletRequest("PUT", "/api/v2/event-trigger/receiver");
        if (signedIn) request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-synthetic");
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private static MockHttpServletRequest admin() {
        return request(false, true);
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    private static void assertRefusal(ResponseEntity<Map<String, Object>> response, int status, String code) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, response.getBody().get("code"));
        assertEquals(2, response.getBody().size(), "code and message only");
        String message = String.valueOf(response.getBody().get("message"));
        assertFalse(message.isBlank());
        assertFalse(message.contains(MARKER), "a refusal never echoes the input");
    }

    @Test
    void aSecurityAdminSetsTheReceiverAndAnswersWithTheReceiverObject() {
        var response = controller(true).setReceiver(map("transport", "UDP", "port", 5514, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        var receiver = (EventTriggerStatusResponse.Receiver) response.getBody().get("receiver");
        assertEquals("UDP", receiver.configured().transport());
        assertEquals(5514, receiver.configured().port());
        assertTrue(receiver.mayWrite());
        assertEquals(List.of("event_intake_listener_set|actor-synthetic|UDP|5514|" + REASON), receiverStore.calls);

        var off = controller(true).setReceiver(map("transport", "NONE", "port", null, "reason", REASON), admin());
        assertEquals(200, off.getStatusCode().value());
        assertEquals("NOT_CONFIGURED", ((EventTriggerStatusResponse.Receiver) off.getBody().get("receiver")).problem());
    }

    @Test
    void aPrivilegedPortAnswersWithTheWarningNotARefusal() {
        var response = controller(true).setReceiver(map("transport", "TCP", "port", 514, "reason", REASON), admin());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(List.of("PRIVILEGED_PORT"), ((EventTriggerStatusResponse.Receiver) response.getBody().get("receiver")).warnings());
    }

    @Test
    void everyReceiverRefusalIsItsClosedWord() {
        var c = controller(true);
        assertRefusal(c.setReceiver(map("transport", MARKER, "port", 5514, "reason", REASON), admin()), 400, "TRANSPORT_NOT_ALLOWED");
        assertRefusal(c.setReceiver(map("port", 5514, "reason", REASON), admin()), 400, "TRANSPORT_MISSING");
        assertRefusal(c.setReceiver(map("transport", "UDP", "reason", REASON), admin()), 400, "PORT_MISSING");
        assertRefusal(c.setReceiver(map("transport", "UDP", "port", MARKER, "reason", REASON), admin()), 400, "PORT_NOT_A_NUMBER");
        assertRefusal(c.setReceiver(map("transport", "UDP", "port", 70000, "reason", REASON), admin()), 400, "PORT_OUT_OF_RANGE");
        assertRefusal(c.setReceiver(map("transport", "UDP", "port", 5514, "reason", "short"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.setReceiver(map("transport", "UDP", "port", 5514, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertRefusal(c.setReceiver(map("transport", 7, "port", 5514, "reason", REASON), admin()), 400, "BODY_INVALID");
        assertRefusal(c.setReceiver(null, admin()), 400, "BODY_INVALID");
        assertTrue(receiverStore.calls.isEmpty());
    }

    @Test
    void aSourceIsEnrolledWithItsRowAndRemovedWithAnAuditedReason() {
        var c = controller(true);
        var created = c.addSource(map("sourceId", "cp-src-1", "sourceAddress", "192.0.2.10", "domainLabel", "Domain-TANGO", "reason", REASON), admin());
        assertEquals(201, created.getStatusCode().value());
        var row = (EventTriggerStatusResponse.SourceRow) created.getBody().get("source");
        assertEquals("cp-src-1", row.sourceRef());
        assertEquals("Domain-TANGO", row.domainLabel());
        assertEquals("PASSIVE_NO_HEARTBEAT", row.livenessState());
        assertFalse(created.getBody().toString().contains("192.0.2.10"), "the address is never answered back");

        var removed = c.removeSource("cp-src-1", map("reason", "gateway retired"), admin());
        assertEquals(200, removed.getStatusCode().value());
        assertEquals(Boolean.TRUE, removed.getBody().get("removed"));
        assertTrue(receiverStore.sources.isEmpty());
        assertTrue(receiverStore.calls.contains("event_intake_source_remove|actor-synthetic|cp-src-1|gateway retired"));
    }

    @Test
    void everySourceRefusalIsItsClosedWord() {
        var c = controller(true);
        assertEquals(201, c.addSource(map("sourceId", "cp-src-1", "sourceAddress", "192.0.2.10", "reason", REASON), admin()).getStatusCode().value());
        assertRefusal(c.addSource(map("sourceId", "192.0.2.99", "sourceAddress", "192.0.2.11", "reason", REASON), admin()), 400, "SOURCE_ID_INVALID");
        assertRefusal(c.addSource(map("sourceId", MARKER + " x", "sourceAddress", "192.0.2.11", "reason", REASON), admin()), 400, "SOURCE_ID_INVALID");
        assertRefusal(c.addSource(map("sourceId", "cp-src-2", "sourceAddress", MARKER, "reason", REASON), admin()), 400, "SOURCE_ADDRESS_INVALID");
        assertRefusal(c.addSource(map("sourceId", "cp-src-2", "sourceAddress", "192.0.2.11", "reason", "no"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.addSource(map("sourceId", "cp-src-1", "sourceAddress", "192.0.2.11", "reason", REASON), admin()), 409, "SOURCE_ID_DUPLICATE");
        assertRefusal(c.addSource(map("sourceId", "cp-src-2", "sourceAddress", "192.0.2.10", "reason", REASON), admin()), 409, "SOURCE_ADDRESS_DUPLICATE");
        assertRefusal(c.addSource(map("sourceId", "cp-src-2", "sourceAddress", 5, "reason", REASON), admin()), 400, "BODY_INVALID");
        assertRefusal(c.removeSource("cp-src-9", map("reason", REASON), admin()), 404, "SOURCE_NOT_FOUND");
        assertRefusal(c.removeSource(MARKER, map("reason", REASON), admin()), 404, "SOURCE_NOT_FOUND");
        assertRefusal(c.removeSource("cp-src-1", map("reason", "no"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.removeSource("cp-src-1", null, admin()), 400, "BODY_INVALID");
        assertEquals(1, receiverStore.sources.size());
    }

    @Test
    void theVendorOfASourceIsTakenFromTheBodyAndAnUnknownOneIsItsClosedWord() {
        var c = controller(true);
        assertEquals(201, c.addSource(map("sourceId", "pan-src-1", "vendor", "PALO_ALTO", "sourceAddress", "192.0.2.30",
                "reason", REASON), admin()).getStatusCode().value());
        assertEquals("PALO_ALTO", receiverStore.sources.get(0).vendor());
        assertRefusal(c.addSource(map("sourceId", "x-src-1", "vendor", "JUNOS", "sourceAddress", "192.0.2.31",
                "reason", REASON), admin()), 400, "VENDOR_INVALID");
        assertRefusal(c.addSource(map("sourceId", "x-src-1", "vendor", 7, "sourceAddress", "192.0.2.31",
                "reason", REASON), admin()), 400, "BODY_INVALID");
        assertEquals(1, receiverStore.sources.size());
    }

    @Test
    void theKillSwitchChangesOneRowAndAnswersWithTheStatusObject() {
        var c = controller(true);
        var on = c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", REASON), admin());
        assertEquals(200, on.getStatusCode().value());
        var summary = (EventTriggerKillSwitchSummarizer.Summary) on.getBody().get("killSwitch");
        assertTrue(summary.globalEnabled());
        assertEquals(List.of("CHECK_POINT"), summary.haltedVendors(), "the vendor switch is still off");
        assertEquals(List.of("actor-synthetic|GLOBAL|GLOBAL|true|" + REASON), settingsStore.updates);
        var off = c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", false, "reason", REASON), admin());
        assertFalse(((EventTriggerKillSwitchSummarizer.Summary) off.getBody().get("killSwitch")).globalEnabled());
    }

    @Test
    void everyKillSwitchRefusalMapsTheSettingsServiceWord() {
        var c = controller(true);
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", "no"), admin()), 400, "REASON_TOO_SHORT");
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", "x".repeat(501)), admin()), 400, "REASON_TOO_LONG");
        assertRefusal(c.setKillSwitch(map("level", MARKER, "key", "GLOBAL", "enabled", true, "reason", REASON), admin()), 404, "UNKNOWN_SETTING");
        assertRefusal(c.setKillSwitch(map("level", "EVENT_SOURCE", "key", "never-enrolled", "enabled", true, "reason", REASON), admin()), 404, "UNKNOWN_SETTING");
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", " ", "enabled", true, "reason", REASON), admin()), 404, "UNKNOWN_SETTING");
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", "yes", "reason", REASON), admin()), 400, "BODY_INVALID");
        settingsStore.failing = true;
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", REASON), admin()), 503, "STORE_UNAVAILABLE");
        assertTrue(settingsStore.rows.stream().noneMatch(EventTriggerSettingsStore.Row::enabled), "no row was switched on");
    }

    @Test
    void aSessionWithoutTheRoleIsRefusedBeforeAnythingIsWritten() {
        var c = controller(false);
        assertRefusal(c.setReceiver(map("transport", "UDP", "port", 5514, "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(c.addSource(map("sourceId", "cp-src-1", "sourceAddress", "192.0.2.10", "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(c.removeSource("cp-src-1", map("reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", REASON), admin()), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        assertTrue(receiverStore.calls.isEmpty());
        assertTrue(settingsStore.updates.isEmpty());
    }

    @Test
    void theAiviewPersonaAndASessionlessRequestNeverWriteEvenWithTheRoleHeld() {
        var c = controller(true);
        for (boolean signedIn : new boolean[] {true, false}) {
            boolean aiview = signedIn;
            var request = request(aiview, signedIn);
            assertRefusal(c.setReceiver(map("transport", "UDP", "port", 5514, "reason", REASON), request), 403, "EVENT_TRIGGER_NOT_PERMITTED");
            assertRefusal(c.addSource(map("sourceId", "cp-src-1", "sourceAddress", "192.0.2.10", "reason", REASON), request), 403, "EVENT_TRIGGER_NOT_PERMITTED");
            assertRefusal(c.removeSource("cp-src-1", map("reason", REASON), request), 403, "EVENT_TRIGGER_NOT_PERMITTED");
            assertRefusal(c.setKillSwitch(map("level", "GLOBAL", "key", "GLOBAL", "enabled", true, "reason", REASON), request), 403, "EVENT_TRIGGER_NOT_PERMITTED");
        }
        assertTrue(receiverStore.calls.isEmpty());
        assertTrue(settingsStore.updates.isEmpty());
        assertNotNull(settingsStore.rows);
    }
}
