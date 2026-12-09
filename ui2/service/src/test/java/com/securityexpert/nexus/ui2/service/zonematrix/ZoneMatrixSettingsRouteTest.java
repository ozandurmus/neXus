package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.routes.PolicyRoutes;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * {@code GET} / {@code PUT /api/v2/zone-matrix/settings} (ZONE_MATRIX_CONTRACT.md 5.9, 6.2 item 9, Amendment 2026-11-23; PO
 * rule 2026-12-02) through MockMvc against the real settings service over an in-memory store: the shape, validation with the
 * range in the words, the same value as a no-op, the security_admin check on top of the gate action, the masked persona
 * refused, the literal {@code settings} path, and the ZM-40 size filter. The gate's per-role verdict is the route decision
 * table's (checked against the real gate by {@code RouteAuthorizationDecisionTableTest}).
 */
class ZoneMatrixSettingsRouteTest {
    private static final Instant NOW = Instant.parse("2026-11-25T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ROUTE = "/api/v2/zone-matrix/settings";

    private FakeZoneMatrixSettingsRepository store;
    private MockMvc mvc;
    private Set<String> roles = Set.of();

    @BeforeEach
    void setUp() {
        var clock = Clock.fixed(NOW, ZoneOffset.UTC);
        store = new FakeZoneMatrixSettingsRepository(clock);
        mvc = mvc(new ZoneMatrixSettingsService(store, clock));
    }

    private MockMvc mvc(ZoneMatrixSettingsService settings) {
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).stream().anyMatch(roles::contains) ? permitted : denied);
        when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenAnswer(call ->
                ((Optional<?>) call.getArgument(1)).map(roles::contains).orElse(false) ? permitted : denied);
        var service = new ZoneMatrixService(new ZoneMatrixServiceTest.Memory(), new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return false; }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC));
        var controller = new ZoneMatrixController(service, mock(ZoneMatrixRunService.class), rbac, new ActionRegistry(), settings);
        return MockMvcBuilders.standaloneSetup(controller).addFilters(new ZoneMatrixRequestSizeFilter()).build();
    }

    private MockHttpServletResponse send(MockHttpServletRequestBuilder builder, boolean replayViewer, String... roleTokens) throws Exception {
        roles = Set.of(roleTokens);
        builder.requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + String.join("-", roleTokens));
        if (replayViewer) builder.requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return mvc.perform(builder).andReturn().getResponse();
    }

    private MockHttpServletResponse read(String... roleTokens) throws Exception { return send(get(ROUTE), false, roleTokens); }

    private MockHttpServletResponse write(String body, String... roleTokens) throws Exception {
        return send(put(ROUTE).contentType(MediaType.APPLICATION_JSON).content(body), false, roleTokens);
    }

    private static Map<?, ?> json(MockHttpServletResponse response) throws Exception {
        return MAPPER.readValue(response.getContentAsString(), Map.class);
    }

    // ------------------------------------------------------------------ GET

    @Test
    void getAnswersTheInterimDefaultTheRangeTheLabelAndWhetherTheCallerMaySet() throws Exception {
        var response = read(RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        var body = json(response);
        assertNull(body.get("staleness_hours"));
        assertTrue(body.containsKey("staleness_hours"), "the field is present, null while none is set");
        assertEquals(24, body.get("interim_hours"));
        assertEquals(1, body.get("min_hours"));
        assertEquals(720, body.get("max_hours"));
        assertEquals(true, body.get("interim"));
        assertEquals(ZoneMatrixSummaryView.INTERIM_THRESHOLD_LABEL, body.get("label"));
        assertNull(body.get("updated_at"));
        assertEquals(true, body.get("can_set"));
        assertNotNull(body.get("can"), "the caller's affordances travel with the body like every zone matrix read");
    }

    @Test
    void getAnswersAStoredValueWithItsOperatorLabelAndTime() throws Exception {
        store.hours = 48;
        store.updatedAt = Instant.parse("2026-11-24T10:00:00Z");
        var body = json(read(RoleToken.VIEWER));
        assertEquals(48, body.get("staleness_hours"));
        assertEquals(false, body.get("interim"));
        assertEquals("source: set by an operator (security_admin) on 2026-11-24; not stated by the bank", body.get("label"));
        assertEquals("2026-11-24T10:00:00Z", body.get("updated_at"));
        assertEquals(false, body.get("can_set"), "a viewer reads it and may not set it");
    }

    @Test
    void theMaskedPersonaReadsItAndNeverMaySet() throws Exception {
        var response = send(get(ROUTE), true, RoleToken.REPLAY_VIEWER);
        assertEquals(200, response.getStatus());
        assertEquals(false, json(response).get("can_set"));
    }

    @Test
    void aFailingReadIsAnHonest503NotAnInterimGuess() throws Exception {
        store.failReads = true;
        var response = read(RoleToken.SECURITY_ADMIN);
        assertEquals(503, response.getStatus());
        assertEquals("SETTINGS_UNAVAILABLE", json(response).get("error"));
    }

    // ------------------------------------------------------------------ PUT

    @Test
    void aValidValueIsStoredAuditedByTheActorAndAnswered() throws Exception {
        var response = write("{\"staleness_hours\":6}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        var body = json(response);
        assertEquals(6, body.get("staleness_hours"));
        assertEquals(true, body.get("changed"));
        assertEquals(false, body.get("interim"));
        assertTrue(String.valueOf(body.get("label")).contains("set by an operator"));
        assertEquals(List.of("actor-" + RoleToken.SECURITY_ADMIN + ":6"), store.writes);
        assertEquals(6, store.hours);
    }

    @Test
    void theBoundsOneAndSevenTwentyAreAccepted() throws Exception {
        assertEquals(200, write("{\"staleness_hours\":1}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(200, write("{\"staleness_hours\":720}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(720, store.hours);
    }

    @Test
    void zeroSevenTwentyOneNegativeTextFractionAndMissingFieldAreRefusedWithTheRangeInTheWords() throws Exception {
        for (String bad : List.of("{\"staleness_hours\":0}", "{\"staleness_hours\":721}", "{\"staleness_hours\":-5}",
                "{\"staleness_hours\":\"abc\"}", "{\"staleness_hours\":\"24\"}", "{\"staleness_hours\":1.5}",
                "{\"staleness_hours\":true}", "{\"staleness_hours\":[6]}", "{}", "{\"hours\":6}",
                "{\"staleness_hours\":6,\"extra\":1}")) {
            var response = write(bad, RoleToken.SECURITY_ADMIN);
            assertEquals(400, response.getStatus(), bad);
            var body = json(response);
            assertEquals("INVALID_STALENESS_HOURS", body.get("error"), bad);
            assertTrue(String.valueOf(body.get("reason")).contains("1 to 720"), bad);
        }
        assertEquals(List.of(), store.writes, "a refused value is never stored");
    }

    @Test
    void anEmptyOrUnreadableBodyIsRefused() throws Exception {
        roles = Set.of(RoleToken.SECURITY_ADMIN);
        var empty = send(put(ROUTE), false, RoleToken.SECURITY_ADMIN);
        assertEquals(400, empty.getStatus());
        assertEquals(400, write("not json", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(List.of(), store.writes);
    }

    @Test
    void nullClearsBackToTheInterimValue() throws Exception {
        write("{\"staleness_hours\":6}", RoleToken.SECURITY_ADMIN);
        var response = write("{\"staleness_hours\":null}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, response.getStatus());
        var body = json(response);
        assertNull(body.get("staleness_hours"));
        assertEquals(true, body.get("interim"));
        assertEquals(true, body.get("changed"));
        assertEquals(ZoneMatrixSummaryView.INTERIM_THRESHOLD_LABEL, body.get("label"));
        assertNull(store.hours);
    }

    @Test
    void theSameValueIsANoOp200WithNoSecondWrite() throws Exception {
        write("{\"staleness_hours\":6}", RoleToken.SECURITY_ADMIN);
        var again = write("{\"staleness_hours\":6}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, again.getStatus());
        assertEquals(false, json(again).get("changed"));
        assertEquals(1, store.writes.size());
        var clearTwice = write("{\"staleness_hours\":null}", RoleToken.SECURITY_ADMIN);
        assertEquals(true, json(clearTwice).get("changed"));
        assertEquals(false, json(write("{\"staleness_hours\":null}", RoleToken.SECURITY_ADMIN)).get("changed"));
        assertEquals(2, store.writes.size());
    }

    // ------------------------------------------------------------------ the resolved-by-version window (Amendment 2026-12-09)

    @Test
    void getCarriesTheWindowItsDefaultItsRangeAndItsLabel() throws Exception {
        var body = json(read(RoleToken.SECURITY_ADMIN));
        assertTrue(body.containsKey("resolved_window_days"));
        assertNull(body.get("resolved_window_days"));
        assertEquals(7, body.get("resolved_window_days_in_force"));
        assertEquals(7, body.get("resolved_window_days_default"));
        assertEquals(1, body.get("resolved_window_days_min"));
        assertEquals(90, body.get("resolved_window_days_max"));
        assertEquals("default", body.get("resolved_window_days_source"));
        store.days = 30;
        store.updatedAt = Instant.parse("2026-11-24T10:00:00Z");
        var set = json(read(RoleToken.VIEWER));
        assertEquals(30, set.get("resolved_window_days"));
        assertEquals(30, set.get("resolved_window_days_in_force"));
        assertEquals("set by an operator", set.get("resolved_window_days_source"));
        assertEquals(false, set.get("can_set"));
    }

    @Test
    void aSecurityAdminSetsTheWindowAloneOrWithTheHoursAndTheBoundsAreAccepted() throws Exception {
        var alone = write("{\"resolved_window_days\":30}", RoleToken.SECURITY_ADMIN);
        assertEquals(200, alone.getStatus());
        var body = json(alone);
        assertEquals(30, body.get("resolved_window_days"));
        assertEquals(true, body.get("changed"));
        assertEquals(true, body.get("can_set"));
        assertNull(store.hours, "the hours are left as they were");
        assertEquals(200, write("{\"resolved_window_days\":1}", RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(200, write("{\"resolved_window_days\":90}", RoleToken.SECURITY_ADMIN).getStatus());
        var both = json(write("{\"staleness_hours\":6,\"resolved_window_days\":14}", RoleToken.SECURITY_ADMIN));
        assertEquals(6, both.get("staleness_hours"));
        assertEquals(14, both.get("resolved_window_days"));
        assertEquals("actor-" + RoleToken.SECURITY_ADMIN + ":6:days:14", store.writes.get(store.writes.size() - 1));
    }

    @Test
    void nullClearsTheWindowAndTheSameValueIsANoOp() throws Exception {
        write("{\"resolved_window_days\":30}", RoleToken.SECURITY_ADMIN);
        assertEquals(false, json(write("{\"resolved_window_days\":30}", RoleToken.SECURITY_ADMIN)).get("changed"));
        var cleared = json(write("{\"resolved_window_days\":null}", RoleToken.SECURITY_ADMIN));
        assertEquals(true, cleared.get("changed"));
        assertNull(cleared.get("resolved_window_days"));
        assertEquals(7, cleared.get("resolved_window_days_in_force"));
        assertNull(store.days);
        assertEquals(2, store.writes.size());
    }

    @Test
    void anOutOfRangeOrNonIntegerWindowIsRefusedWithTheRangeInTheWordsAndNothingIsStored() throws Exception {
        for (String bad : List.of("{\"resolved_window_days\":0}", "{\"resolved_window_days\":91}", "{\"resolved_window_days\":-1}",
                "{\"resolved_window_days\":\"30\"}", "{\"resolved_window_days\":2.5}", "{\"resolved_window_days\":true}",
                "{\"resolved_window_days\":30,\"extra\":1}", "{\"staleness_hours\":6,\"resolved_window_days\":91}")) {
            var response = write(bad, RoleToken.SECURITY_ADMIN);
            assertEquals(400, response.getStatus(), bad);
            var body = json(response);
            assertEquals("INVALID_RESOLVED_WINDOW_DAYS", body.get("error"), bad);
            assertTrue(String.valueOf(body.get("reason")).contains("1 to 90"), bad);
        }
        assertEquals(List.of(), store.writes, "a refused body stores neither value");
    }

    @Test
    void aNonWriterCannotSetTheWindow() throws Exception {
        for (String role : List.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER)) {
            assertEquals(403, write("{\"resolved_window_days\":30}", role).getStatus(), role);
        }
        assertEquals(403, write("{\"resolved_window_days\":30}").getStatus());
        assertEquals(List.of(), store.writes);
        assertNull(store.days);
    }

    // ------------------------------------------------------------------ who may write

    @Test
    void aComplianceAdminPassesTheGateActionButNotTheSecurityAdminCheck() throws Exception {
        var response = write("{\"staleness_hours\":6}", RoleToken.COMPLIANCE_ADMIN);
        assertEquals(403, response.getStatus());
        assertEquals("SECURITY_ADMIN_REQUIRED", json(response).get("error"));
        assertEquals(List.of(), store.writes);
    }

    @Test
    void aViewerAndACallerWithNoRoleAreRefused() throws Exception {
        assertEquals(403, write("{\"staleness_hours\":6}", RoleToken.VIEWER).getStatus());
        assertEquals(403, write("{\"staleness_hours\":6}").getStatus());
        assertEquals(List.of(), store.writes);
    }

    @Test
    void theMaskedPersonaIsRefusedEvenWithSecurityAdminAlsoHeld() throws Exception {
        var response = send(put(ROUTE).contentType(MediaType.APPLICATION_JSON).content("{\"staleness_hours\":6}"), true,
                RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER);
        assertEquals(403, response.getStatus());
        assertEquals("READ_ONLY_PERSONA", json(response).get("error"));
        assertEquals(List.of(), store.writes);
    }

    // ------------------------------------------------------------------ route shape

    @Test
    void theLiteralSettingsPathIsItsOwnRouteAndNotAnIdOfAnyNeighbour() throws Exception {
        // GET /versions/{id} is the only id-shaped zone matrix read; "settings" at the base is the settings route.
        var body = json(read(RoleToken.SECURITY_ADMIN));
        assertTrue(body.containsKey("staleness_hours") && body.containsKey("min_hours"), "served by the settings handler");
        assertFalse(body.containsKey("versions"));
        // and the gate map names both verbs by their literal path, with the actions the brief fixes
        assertEquals(ActionRegistry.ZONE_MATRIX_READ, PolicyRoutes.ACTION_ID_BY_ROUTE.get("GET /api/v2/zone-matrix/settings"));
        assertEquals(ActionRegistry.ZONE_MATRIX_EDIT, PolicyRoutes.ACTION_ID_BY_ROUTE.get("PUT /api/v2/zone-matrix/settings"));
        assertEquals(ActionRegistry.ZONE_MATRIX_READ, PolicyRoutes.ACTION_ID_BY_ROUTE.get("GET /api/v2/zone-matrix/versions/*"));
    }

    @Test
    void theSizeFilterRefusesAnOversizedBodyBeforeTheControllerReadsIt() throws Exception {
        String huge = "{\"staleness_hours\":6,\"pad\":\"" + "x".repeat(ZoneMatrixRequestSizeFilter.MAX_REQUEST_BYTES) + "\"}";
        var response = write(huge, RoleToken.SECURITY_ADMIN);
        assertEquals(413, response.getStatus());
        assertEquals(List.of(), store.writes);
    }

    @Test
    void withoutTheSettingsServiceBothRoutesAnswer503() throws Exception {
        mvc = mvc(null);
        assertEquals(503, read(RoleToken.SECURITY_ADMIN).getStatus());
        assertEquals(503, write("{\"staleness_hours\":6}", RoleToken.SECURITY_ADMIN).getStatus());
    }
}
