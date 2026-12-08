package com.securityexpert.nexus.ui2.service.device.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupDeviationSettingsRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.routes.BackupRoutes;

/**
 * {@code GET} / {@code PUT /api/v2/backups/deviations/settings} (PO rule 2026-12-02 "configurable, not constant") through
 * MockMvc against the real settings service over an in-memory store: the shape, validation with the range in the words, the
 * same value as a no-op, the security_admin check on top of the gate action, the masked persona refused, the literal
 * {@code settings} path, and the service's cache and fallback with an injected clock. The gate's per-role verdict is the route
 * decision table's. The audit row of a write is checked on PostgreSQL (BackupDeviationSettingsRepositoryTest).
 */
class BackupDeviationSettingsControllerTest {
    private static final Instant NOW = Instant.parse("2026-12-05T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ROUTE = "/api/v2/backups/deviations/settings";

    /** A clock the test moves. */
    private static final class MovableClock extends Clock {
        Instant now = NOW;

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private static final class MemoryRepository implements BackupDeviationSettingsRepository {
        Optional<Settings> row = Optional.of(new Settings(7, NOW.minusSeconds(86_400), "backup-deviation-migration"));
        boolean failReads;
        int reads;
        final List<String> writes = new ArrayList<>();

        @Override public Optional<Settings> read() {
            reads++;
            if (failReads) {
                throw new IllegalStateException("store unavailable");
            }
            return row;
        }

        @Override public Settings writeWindowDays(String actorFingerprint, int windowDays) {
            writes.add(actorFingerprint + ":" + windowDays);
            row = Optional.of(new Settings(windowDays, NOW, actorFingerprint));
            return row.get();
        }
    }

    private final MovableClock clock = new MovableClock();
    private MemoryRepository store;
    private BackupDeviationSettingsService service;
    private MockMvc mvc;
    private Set<String> roles = Set.of();

    @BeforeEach
    void setUp() {
        store = new MemoryRepository();
        service = new BackupDeviationSettingsService(store, clock);
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).stream().anyMatch(roles::contains) ? permitted : denied);
        mvc = MockMvcBuilders.standaloneSetup(new BackupDeviationSettingsController(service, new ActionRegistry(), rbac)).build();
    }

    private MockHttpServletResponse send(MockHttpServletRequestBuilder builder, boolean replayViewer, String... roleTokens) throws Exception {
        roles = Set.of(roleTokens);
        builder.requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + String.join("-", roleTokens));
        if (replayViewer) {
            builder.requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        }
        return mvc.perform(builder).andReturn().getResponse();
    }

    private MockHttpServletResponse read(String... roleTokens) throws Exception {
        return send(get(ROUTE), false, roleTokens);
    }

    private MockHttpServletResponse write(String body, String... roleTokens) throws Exception {
        return send(put(ROUTE).contentType(MediaType.APPLICATION_JSON).content(body), false, roleTokens);
    }

    private static Map<?, ?> json(MockHttpServletResponse response) throws Exception {
        return MAPPER.readValue(response.getContentAsString(), Map.class);
    }

    // ------------------------------------------------------------------ routes

    @Test
    void theRoutesAreMappedToTheReadActionAndASecurityAdminWriteAction() {
        assertEquals(ActionRegistry.DEVICE_BACKUP_READ, BackupRoutes.ACTION_ID_BY_ROUTE.get("GET " + ROUTE));
        assertEquals(ActionRegistry.BACKUP_DEVIATION_SETTINGS_WRITE, BackupRoutes.ACTION_ID_BY_ROUTE.get("PUT " + ROUTE));
        var descriptor = new ActionRegistry().find(ActionRegistry.BACKUP_DEVIATION_SETTINGS_WRITE).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), descriptor.requiredRoleTokens());
        // the size-anomaly accept route keeps its own wildcard shape: the literal "settings" is not an anomaly id
        assertEquals(ActionRegistry.BACKUP_SIZE_ANOMALY_ACCEPT,
                BackupRoutes.ACTION_ID_BY_ROUTE.get("POST /api/v2/backups/deviations/size-anomalies/*/accept"));
    }

    // ------------------------------------------------------------------ GET

    @Test
    void getAnswersTheDefaultTheBoundsTheSourceAndWhetherTheCallerMaySet() throws Exception {
        var response = read(RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        var body = json(response);
        assertEquals(7, body.get("window_days"));
        assertEquals(7, body.get("default_days"));
        assertEquals(1, body.get("min_days"));
        assertEquals(30, body.get("max_days"));
        assertEquals("DEFAULT", body.get("window_source"));
        assertEquals("2026-12-04T09:00:00Z", body.get("updated_at"));
        assertEquals(true, body.get("can_set"));
    }

    @Test
    void getAnswersAStoredValueAsSettingAndANonAdminCannotSet() throws Exception {
        store.row = Optional.of(new BackupDeviationSettingsRepository.Settings(14, NOW, "actor-x"));
        var body = json(read(RoleToken.VIEWER));
        assertEquals(14, body.get("window_days"));
        assertEquals("SETTING", body.get("window_source"));
        assertEquals(false, body.get("can_set"));
    }

    @Test
    void theMaskedPersonaReadsItAndNeverMaySet() throws Exception {
        var response = send(get(ROUTE), true, RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        assertEquals(false, json(response).get("can_set"));
    }

    @Test
    void aMissingRowReadsAsTheDefault() throws Exception {
        store.row = Optional.empty();
        var body = json(read(RoleToken.SECURITY_ADMIN));
        assertEquals(7, body.get("window_days"));
        assertEquals("DEFAULT", body.get("window_source"));
        assertNull(body.get("updated_at"));
    }

    @Test
    void aFailingReadIsAnHonest503() throws Exception {
        store.failReads = true;
        var response = read(RoleToken.SECURITY_ADMIN);
        assertEquals(503, response.getStatus());
        assertEquals("SETTINGS_UNAVAILABLE", json(response).get("error"));
    }

    // ------------------------------------------------------------------ PUT

    @Test
    void aValidValueIsStoredByTheActorAndAnswered() throws Exception {
        var response = write("{\"window_days\":14}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        var body = json(response);
        assertEquals(14, body.get("window_days"));
        assertEquals(true, body.get("changed"));
        assertEquals("SETTING", body.get("window_source"));
        assertEquals(true, body.get("can_set"));
        assertEquals(List.of("actor-" + RoleToken.SECURITY_ADMIN + ":14"), store.writes);
    }

    @Test
    void theBoundsOneAndThirtyAreAccepted() throws Exception {
        assertEquals(200, write("{\"window_days\":1}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(200, write("{\"window_days\":30}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(2, store.writes.size());
    }

    @Test
    void theSameValueIsANoOpOk() throws Exception {
        var response = write("{\"window_days\":7}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        assertEquals(false, json(response).get("changed"));
        assertTrue(store.writes.isEmpty(), "the same value writes nothing");
    }

    @Test
    void outOfRangeAndNonIntegerValuesAreRefusedWithTheRangeInTheWords() throws Exception {
        for (String body : List.of("{\"window_days\":0}", "{\"window_days\":31}", "{\"window_days\":-1}", "{\"window_days\":\"abc\"}",
                "{\"window_days\":\"14\"}", "{\"window_days\":7.5}", "{\"window_days\":null}", "{\"window_days\":true}",
                "{}", "{\"window_days\":14,\"extra\":1}", "{\"days\":14}")) {
            var response = write(body, RoleToken.SECURITY_ADMIN);
            assertEquals(400, response.getStatus(), body);
            var json = json(response);
            assertEquals("INVALID_WINDOW_DAYS", json.get("error"), body);
            assertTrue(String.valueOf(json.get("message")).contains("from 1 to 30"), body);
        }
        assertEquals(400, send(put(ROUTE).contentType(MediaType.APPLICATION_JSON), false, RoleToken.SECURITY_ADMIN).getStatus());
        assertTrue(store.writes.isEmpty(), "a refused write changes nothing");
    }

    @Test
    void aCallerWithoutSecurityAdminIsRefusedEvenWithTheGate() throws Exception {
        for (String role : List.of(RoleToken.VIEWER, RoleToken.OPERATOR, RoleToken.BACKUP_ADMIN, RoleToken.OPERATION_ADMIN)) {
            var response = write("{\"window_days\":14}", role);
            assertEquals(403, response.getStatus(), role);
            assertEquals("SECURITY_ADMIN_REQUIRED", json(response).get("error"));
        }
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void theMaskedPersonaCanNeverWriteWhateverOtherRoleItHolds() throws Exception {
        var response = send(put(ROUTE).contentType(MediaType.APPLICATION_JSON).content("{\"window_days\":14}"), true,
                RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN);
        assertEquals(403, response.getStatus());
        assertTrue(store.writes.isEmpty());
    }

    // ------------------------------------------------------------------ the supplier

    @Test
    void theWindowIsSevenDaysWithNoRowAndOnAnyReadFailure() {
        store.row = Optional.empty();
        assertEquals(Duration.ofDays(7), service.window());
        store.failReads = true;
        clock.now = NOW.plusSeconds(120);
        assertEquals(Duration.ofDays(7), service.window(), "a failing read never fails a deviations read");
    }

    @Test
    void theStoredWindowIsCachedForSixtySecondsAgainstTheInjectedClock() {
        store.row = Optional.of(new BackupDeviationSettingsRepository.Settings(14, NOW, "actor-x"));
        assertEquals(Duration.ofDays(14), service.window());
        store.row = Optional.of(new BackupDeviationSettingsRepository.Settings(21, NOW, "actor-x"));
        clock.now = NOW.plusSeconds(59);
        assertEquals(Duration.ofDays(14), service.window(), "inside the cache");
        assertEquals(1, store.reads);
        clock.now = NOW.plusSeconds(60);
        assertEquals(Duration.ofDays(21), service.window(), "the cache has expired");
        assertEquals(2, store.reads);
    }

    @Test
    void aWriteMakesTheNextReadSeeTheNewValueWithoutWaiting() throws Exception {
        assertEquals(Duration.ofDays(7), service.window());
        assertEquals(200, write("{\"window_days\":30}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(Duration.ofDays(30), service.window());
    }

    @Test
    void aStoredValueOutsideTheBoundsIsNeverUsed() {
        store.row = Optional.of(new BackupDeviationSettingsRepository.Settings(400, NOW, "actor-x"));
        assertEquals(Duration.ofDays(7), service.window());
        assertFalse(service.read().windowDays() == 7, "the settings read still reports what is stored");
    }
}
