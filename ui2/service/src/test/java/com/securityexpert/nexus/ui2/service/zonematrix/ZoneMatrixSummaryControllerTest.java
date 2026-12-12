package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Version;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Finding;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Witness;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ZoneDefinitionGap;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneBlock;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.PolicyCoverage;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredZoneDefinitionGap;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness;
import java.lang.reflect.Method;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;

/**
 * {@code GET /api/v2/zone-matrix/summary} at the controller (ZONE_MATRIX_CONTRACT.md 3.4, 7.1, ZM-33, ZM-37): status codes,
 * 400 on bad parameters, the masked view for replay_viewer and for callers without {@code policy_read}, and a read-only
 * route set.
 */
class ZoneMatrixSummaryControllerTest {
    private static final Instant NOW = Instant.parse("2026-11-25T08:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ZONE_NAME = "Z-PLANTED-CARDHOLDER";
    private static final String RULE_NAME = "planted-rule-fw-tango-04";
    private static final String POLICY_NAME = "planted-policy-standard";

    private final String zoneA = UUID.randomUUID().toString();
    private final String zoneB = UUID.randomUUID().toString();
    private final String versionId = UUID.randomUUID().toString();
    private ZoneMatrixRunService runs;
    private ZoneMatrixRepository repository;
    private ZoneMatrixController controller;
    private Set<String> roles = Set.of();

    @BeforeEach
    void setUp() {
        var content = new ZoneMatrixContent(List.of(
                new ZoneMatrixContent.Zone(zoneA, ZONE_NAME, "d", "DATABASE", List.of(ZoneBlock.parse("192.0.2.0/25"))),
                new ZoneMatrixContent.Zone(zoneB, "Z-PLANTED-BRANCH", "d", "USER", List.of(ZoneBlock.parse("198.51.100.0/24")))));
        var version = new Version(versionId, 1, "ACTIVE", 2, content.canonicalJson(), content.sha256(), null, "a", NOW, "a", NOW,
                "p", NOW);
        repository = mock(ZoneMatrixRepository.class);
        when(repository.find(versionId)).thenReturn(Optional.of(version));
        when(repository.active()).thenReturn(Optional.of(version));
        var service = new ZoneMatrixService(repository, new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return false; }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC));

        var staleness = ZoneMatrixStaleness.assess(new ZoneMatrixStaleness.PolicyInput("P-1",
                NOW.minus(Duration.ofHours(1)).toString(), ZoneMatrixStaleness.RunState.COMPLETE, versionId, versionId), NOW,
                ZoneMatrixStaleness.INTERIM_PO_2026_11_23);
        var finding = new Finding("P-1", "uid-1", List.of(), List.of(zoneB + "->" + zoneA), "rid-1", 4, RULE_NAME, "s", "Pre rules",
                List.of(), "VIOLATION", "statement DENY_ALL", "HIGH", List.of(), null,
                List.of(new Cell(zoneB, zoneA, "DENY_ALL", "HIGH", List.of("tcp/22"), "via 198.51.100.9",
                        new Witness("192.0.2.17/32", "198.51.100.23/32", "tcp/22", 1L, 2L))),
                List.of(), null, NOW, NOW, NOW, null, null);
        var policy = new PolicyCoverage("P-1", POLICY_NAME, "CP", "src-1", "fw-tango-04.planted.example", "ctr-1", "planted-domain",
                NOW.minus(Duration.ofHours(1)).toString(), 10, staleness, "COMPLETE", List.of(), 0, null, null);
        var summary = new StoredSummary(NOW, ZoneMatrixStaleness.INTERIM_PO_2026_11_23, version, List.of(policy), List.of(),
                List.of(new StoredFinding("run-1", versionId, 1, content.sha256(), staleness.verdict(), staleness.snapshotAge(), finding)),
                null, List.of(), Map.of(), List.of(new ZoneMatrixRunService.CellCount(zoneB, zoneA, 2, 1, "HIGH")));
        runs = mock(ZoneMatrixRunService.class);
        when(runs.storedSummary()).thenReturn(summary);

        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).stream().anyMatch(roles::contains) ? permitted : denied);
        controller = new ZoneMatrixController(service, runs, rbac, new ActionRegistry());
    }

    private MockHttpServletRequest request(boolean replayViewer, String... roleTokens) {
        roles = Set.of(roleTokens);
        var request = new MockHttpServletRequest("GET", "/api/v2/zone-matrix/summary");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + String.join("-", roleTokens));
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static String json(ResponseEntity<?> response) throws Exception { return MAPPER.writeValueAsString(response.getBody()); }

    @Test
    void aSecurityAdministratorReadsNamesButNeverAddressesOrWitnesses() throws Exception {
        var response = controller.summary(null, null, null, request(false, RoleToken.SECURITY_ADMIN));
        assertEquals(200, response.getStatusCode().value());
        String body = json(response);
        assertTrue(body.contains(RULE_NAME) && body.contains(ZONE_NAME) && body.contains(POLICY_NAME));
        for (String forbidden : List.of("192.0.2.", "198.51.100.", "\"witness\"", "\"nat_view\"", "\"blocks\"")) {
            assertFalse(body.contains(forbidden), "body carries " + forbidden);
        }
        assertNotNull(((Map<?, ?>) response.getBody()).get("can"), "the caller's affordances travel with the body");
    }

    @Test
    void theCellCountsTravelOnTheWireWithNamesForAdministratorsAndPseudonymsForTheReplayViewer() throws Exception {
        var body = (Map<?, ?>) controller.summary(null, null, null, request(false, RoleToken.SECURITY_ADMIN)).getBody();
        for (String key : List.of("cell_counts", "cell_counts_exact", "cell_counts_total", "cell_counts_returned",
                "cell_counts_more", "cell_counts_capped")) {
            assertTrue(body.containsKey(key), "missing key " + key);
        }
        var row = (Map<?, ?>) ((List<?>) body.get("cell_counts")).get(0);
        assertEquals(zoneB, row.get("source_zone_id"));
        assertEquals("Z-PLANTED-BRANCH", row.get("source_name"));
        assertEquals(ZONE_NAME, row.get("destination_name"));
        assertEquals(2, row.get("headline_rules"));
        assertEquals(1, row.get("outside_headline_rules"));
        assertEquals("HIGH", row.get("highest_severity"));
        assertEquals(1, body.get("cell_counts_total"));
        assertEquals(false, body.get("cell_counts_capped"));
        String masked = json(controller.summary(null, null, null, request(true, RoleToken.REPLAY_VIEWER)));
        assertTrue(masked.contains("\"cell_counts\":[{"));
        assertFalse(masked.contains("Z-PLANTED-BRANCH") || masked.contains(ZONE_NAME));
    }

    /**
     * No built-in role reads the zone matrix without policy_read since module structure step 2 (contract section 4.4:
     * viewer and compliance_admin read policy read-only), so a synthetic token outside every policy read role keeps the
     * masking path covered.
     */
    private static final String NO_POLICY_READ = "role:synthetic_zone_reader";

    @Test
    void aCallerWithoutPolicyReadSeesZoneNamesButMaskedPolicyAndRuleNames() throws Exception {
        String body = json(controller.summary(null, null, null, request(false, NO_POLICY_READ)));
        assertTrue(body.contains(ZONE_NAME));
        assertFalse(body.contains(RULE_NAME));
        assertFalse(body.contains(POLICY_NAME));
        assertTrue(body.contains("\"policy_names_masked\":true"));
    }

    @Test
    void theViewerNowHoldsPolicyReadAndSeesPolicyAndRuleNames() throws Exception {
        // Module structure step 2 (contract section 4.4): the viewer reads policy read-only.
        String body = json(controller.summary(null, null, null, request(false, RoleToken.VIEWER)));
        assertTrue(body.contains(ZONE_NAME));
        assertTrue(body.contains(POLICY_NAME));
        assertTrue(body.contains("\"policy_names_masked\":false"));
    }

    @Test
    void theReplayViewerIsAlwaysMaskedEvenWithAnAdministratorBinding() throws Exception {
        for (var req : List.of(request(true, RoleToken.REPLAY_VIEWER), request(true, RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN))) {
            var response = controller.summary(null, null, null, req);
            assertEquals(200, response.getStatusCode().value());
            String body = json(response);
            for (String planted : List.of(ZONE_NAME, "Z-PLANTED-BRANCH", RULE_NAME, POLICY_NAME, "fw-tango-04.planted.example",
                    "planted-domain", "192.0.2.", "198.51.100.")) {
                assertFalse(body.contains(planted), "masked body carries a planted value");
            }
            assertTrue(body.contains("\"masked\":true"));
        }
    }

    @Test
    void badParametersAre400AndNeverReachTheStore() throws Exception {
        record Case(String policy, String outcome, String limit, String extra, String code) {}
        for (var c : List.of(
                new Case(null, null, "0", null, "INVALID_LIMIT"),
                new Case(null, null, "1001", null, "INVALID_LIMIT"),
                new Case(null, null, "ten", null, "INVALID_LIMIT"),
                new Case(null, "COMPLIANT", null, null, "INVALID_OUTCOME"),
                new Case("", null, null, null, "INVALID_POLICY_ID"),
                new Case(null, null, null, "outcomes", "UNKNOWN_PARAMETER"))) {
            var req = request(false, RoleToken.VIEWER);
            if (c.limit() != null) req.addParameter("limit", c.limit());
            if (c.outcome() != null) req.addParameter("outcome", c.outcome());
            if (c.policy() != null) req.addParameter("policy_id", c.policy());
            if (c.extra() != null) req.addParameter(c.extra(), "VIOLATION");
            var response = controller.summary(c.policy(), c.outcome(), c.limit(), req);
            assertEquals(400, response.getStatusCode().value(), c.code());
            assertEquals(c.code(), ((Map<?, ?>) response.getBody()).get("error"));
        }
        verify(runs, never()).storedSummary();

        var unknownPolicy = request(false, RoleToken.VIEWER);
        unknownPolicy.addParameter("policy_id", "P-MISSING");
        var response = controller.summary("P-MISSING", null, null, unknownPolicy);
        assertEquals(400, response.getStatusCode().value());
        assertEquals("UNKNOWN_POLICY", ((Map<?, ?>) response.getBody()).get("error"));
    }

    @Test
    void validFiltersAnswer200WithCapFields() {
        var req = request(false, RoleToken.COMPLIANCE_ADMIN);
        req.addParameter("policy_id", "P-1");
        req.addParameter("outcome", "VIOLATION");
        req.addParameter("limit", "1000");
        var response = controller.summary("P-1", "VIOLATION", "1000", req);
        assertEquals(200, response.getStatusCode().value());
        var body = (Map<?, ?>) response.getBody();
        assertEquals(1, body.get("total_findings"));
        assertEquals(1, body.get("returned"));
        assertEquals(0, body.get("more"));
        assertEquals(false, body.get("capped"));
    }

    // ---- state=resolved (contract 7.1, ZM-32): findings resolved for any reason inside the resolved window -------------

    /** A finding of rule {@code n} of policy {@code policy}, found against this fixture's version, resolved at {@code at}. */
    private Finding resolvedFinding(String policy, int n, Instant at, String reason) {
        return new Finding(policy, "uid-r" + n, List.of(), List.of(zoneB + "->" + zoneA), "rid-r" + n, n, RULE_NAME + "-" + n, "s",
                "Pre rules", List.of(), "VIOLATION", "statement DENY_ALL", "HIGH", List.of(), null,
                List.of(new Cell(zoneB, zoneA, "DENY_ALL", "HIGH", List.of("tcp/22"), "via 198.51.100.9",
                        new Witness("192.0.2.17/32", "198.51.100.23/32", "tcp/22", 1L, 2L))),
                List.of(), null, at.minus(Duration.ofDays(9)), at.minus(Duration.ofDays(9)), at.minus(Duration.ofDays(1)), at, reason);
    }

    private ZoneMatrixRunRepository.ResolvedFinding resolved(String policy, int n, Instant at, String reason) {
        return new ZoneMatrixRunRepository.ResolvedFinding(versionId, 1, at, resolvedFinding(policy, n, at, reason));
    }

    private void stubResolved(ZoneMatrixRunRepository.ResolvedFinding... rows) {
        when(runs.resolvedWithinWindow()).thenReturn(new ZoneMatrixRunService.ResolvedWindow(NOW, 7, List.of(rows)));
    }

    private MockHttpServletRequest resolvedRequest(boolean replayViewer, String... roleTokens) {
        var req = request(replayViewer, roleTokens);
        req.addParameter("state", "resolved");
        return req;
    }

    @Test
    void stateResolvedListsOneFindingPerReasonNewestFirstWithTheDateAndAFixedReasonWord() throws Exception {
        stubResolved(
                resolved("P-1", 2, NOW.minus(Duration.ofDays(3)), "RULE_REMOVED_OR_DISABLED"),
                resolved("P-1", 3, NOW.minus(Duration.ofHours(2)), "RULE_CHANGED"),
                resolved("P-1", 1, NOW.minus(Duration.ofDays(6)), "MATRIX_VERSION_CHANGED"));
        var response = controller.summary(null, null, null, resolvedRequest(false, RoleToken.SECURITY_ADMIN));
        assertEquals(200, response.getStatusCode().value());
        var block = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("resolved_findings");
        assertEquals(7L, block.get("window_days"));
        assertEquals(3, block.get("resolved_total"));
        assertEquals(false, block.get("resolved_truncated"));
        var rows = (List<?>) block.get("rows");
        assertEquals(List.of("RULE_CHANGED", "RULE_REMOVED_OR_DISABLED", "MATRIX_VERSION_CHANGED"),
                rows.stream().map(r -> ((Map<?, ?>) r).get("resolution_reason")).toList(), "newest resolution first");
        assertEquals(NOW.minus(Duration.ofHours(2)).toString(), ((Map<?, ?>) rows.get(0)).get("resolved_at"));
        var first = (Map<?, ?>) rows.get(0);
        for (String key : List.of("policy_source_id", "policy_name", "rule_number", "rule_name", "rule_id", "target_device_ids",
                "violated_pairs", "version_id", "version_number", "first_observed_at", "last_observed_at", "outcome")) {
            assertTrue(first.containsKey(key), "a resolved row carries the open row field " + key);
        }
        assertFalse(first.containsKey("finding_id"), "the witness route reads open findings: a resolved row has no trace key");
        assertEquals("resolved", ((Map<?, ?>) ((Map<?, ?>) response.getBody()).get("filters")).get("state"));
        String body = json(response);
        for (String forbidden : List.of("192.0.2.", "198.51.100.", "\"witness\"", "\"nat_view\"", "\"blocks\"")) {
            assertFalse(body.contains(forbidden), "body carries " + forbidden);
        }
    }

    @Test
    void theAbsentStateLeavesTheOpenFindingAnswerAsItWasAndNeverReadsTheResolvedFindings() throws Exception {
        stubResolved(resolved("P-1", 1, NOW.minus(Duration.ofDays(1)), "RULE_CHANGED"));
        String without = json(controller.summary(null, null, null, request(false, RoleToken.SECURITY_ADMIN)));
        assertFalse(without.contains("resolved_findings"));
        assertFalse(without.contains("\"state\":\"resolved\""));
        assertFalse(without.contains("resolution_reason"));
        verify(runs, never()).resolvedWithinWindow();
        Map<?, ?> withState = MAPPER.readValue(json(controller.summary(null, null, null,
                resolvedRequest(false, RoleToken.SECURITY_ADMIN))), Map.class);
        // Every key the open answer carries is still there with the same value; only the resolved block and filters.state are added.
        Map<?, ?> plain = MAPPER.readValue(without, Map.class);
        for (var entry : plain.entrySet()) {
            if (entry.getKey().equals("filters")) continue;
            assertEquals(MAPPER.writeValueAsString(entry.getValue()), MAPPER.writeValueAsString(withState.get(entry.getKey())),
                    "the open answer key " + entry.getKey() + " is unchanged by state=resolved");
        }
        assertTrue(withState.containsKey("resolved_findings"));
    }

    @Test
    void stateResolvedCapsAtFiveHundredRowsAndSaysHowManyWereLeftOut() {
        var rows = new java.util.ArrayList<ZoneMatrixRunRepository.ResolvedFinding>();
        for (int i = 1; i <= 501; i++) rows.add(resolved("P-1", i, NOW.minus(Duration.ofMinutes(i)), "RULE_CHANGED"));
        when(runs.resolvedWithinWindow()).thenReturn(new ZoneMatrixRunService.ResolvedWindow(NOW, 7, rows));
        var block = (Map<?, ?>) ((Map<?, ?>) controller.summary(null, null, null,
                resolvedRequest(false, RoleToken.SECURITY_ADMIN)).getBody()).get("resolved_findings");
        assertEquals(501, block.get("resolved_total"));
        assertEquals(500, block.get("resolved_returned"));
        assertEquals(500, ((List<?>) block.get("rows")).size());
        assertEquals(1, block.get("resolved_more"));
        assertEquals(true, block.get("resolved_truncated"));
    }

    @Test
    void aResolvedRowIsMaskedLikeAnOpenRowAndNeverCarriesMoreThanOne() throws Exception {
        stubResolved(resolved("P-1", 1, NOW.minus(Duration.ofDays(1)), "RULE_CHANGED"));
        for (var req : List.of(resolvedRequest(true, RoleToken.REPLAY_VIEWER),
                resolvedRequest(true, RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN))) {
            var response = controller.summary(null, null, null, req);
            assertEquals(200, response.getStatusCode().value());
            String body = json(response);
            assertTrue(body.contains("resolution_reason"), "the resolved block is present");
            for (String planted : List.of(ZONE_NAME, "Z-PLANTED-BRANCH", RULE_NAME, POLICY_NAME, "fw-tango-04.planted.example",
                    "planted-domain", "192.0.2.", "198.51.100.")) {
                assertFalse(body.contains(planted), "masked resolved body carries a planted value");
            }
        }
        String noPolicyRead = json(controller.summary(null, null, null, resolvedRequest(false, NO_POLICY_READ)));
        assertFalse(noPolicyRead.contains(RULE_NAME));
        assertFalse(noPolicyRead.contains(POLICY_NAME));
    }

    @Test
    void stateResolvedHonoursThePolicyFilterAndAnUnknownReasonReadsUnknownNotAGuess() {
        stubResolved(resolved("P-1", 1, NOW.minus(Duration.ofDays(1)), "SOMETHING_NEW"),
                resolved("P-OTHER", 2, NOW.minus(Duration.ofDays(2)), "RULE_CHANGED"));
        var req = resolvedRequest(false, RoleToken.SECURITY_ADMIN);
        req.addParameter("policy_id", "P-1");
        var block = (Map<?, ?>) ((Map<?, ?>) controller.summary("P-1", null, null, req).getBody()).get("resolved_findings");
        assertEquals(1, block.get("resolved_total"));
        assertEquals("UNKNOWN", ((Map<?, ?>) ((List<?>) block.get("rows")).get(0)).get("resolution_reason"));
    }

    @Test
    void stateIsFailClosedAnotherValueAndAnUnknownNameAreStillRefusedAndNothingIsRead() {
        var other = request(false, RoleToken.VIEWER);
        other.addParameter("state", "open");
        var response = controller.summary(null, null, null, other);
        assertEquals(400, response.getStatusCode().value());
        assertEquals("INVALID_STATE", ((Map<?, ?>) response.getBody()).get("error"));

        var unknown = resolvedRequest(false, RoleToken.VIEWER);
        unknown.addParameter("states", "resolved");
        var refused = controller.summary(null, null, null, unknown);
        assertEquals(400, refused.getStatusCode().value());
        assertEquals("UNKNOWN_PARAMETER", ((Map<?, ?>) refused.getBody()).get("error"));

        var repeated = resolvedRequest(false, RoleToken.VIEWER);
        repeated.addParameter("state", "resolved");
        assertEquals("REPEATED_PARAMETER", ((Map<?, ?>) controller.summary(null, null, null, repeated).getBody()).get("error"));
        verify(runs, never()).storedSummary();
        verify(runs, never()).resolvedWithinWindow();
    }

    @Test
    void zoneDefinitionGapsNeverExposeRangesEvenToCallersWithZoneMatrixZonesRead() throws Exception {
        String gapRule = "planted-gap-rule-rfc1918";
        String gapSection = "planted-gap-section-branch";
        List<String> ranges = List.of("192.0.2.0/24", "2001:db8::/32");
        StoredSummary base = runs.storedSummary();
        var withGap = new StoredSummary(base.evaluatedAt(), base.stalenessThreshold(), base.activeVersion(),
                base.policies(), base.notEvaluated(), base.findings(), base.headline(),
                base.resolvedByVersionChangeLast7Days(), base.resolvedByVersionChangeByVersion(), base.cellCounts(),
                List.of(new StoredZoneDefinitionGap("P-1", "run-1", versionId, 1,
                        new ZoneDefinitionGap("rid-gap", 9, gapRule, gapSection, ranges))));
        when(runs.storedSummary()).thenReturn(withGap);

        // security_admin (policy_read + zone_matrix_zones_read): sees range_count and raw names, never ranges.
        var secResp = controller.summary(null, null, null, request(false, RoleToken.SECURITY_ADMIN));
        assertEquals(200, secResp.getStatusCode().value());
        var secGaps = (List<?>) ((Map<?, ?>) secResp.getBody()).get("zone_definition_gaps");
        assertEquals(1, secGaps.size());
        var secGap = (Map<?, ?>) secGaps.get(0);
        assertEquals("P-1", secGap.get("policy_source_id"));
        assertEquals(POLICY_NAME, secGap.get("policy_name"));
        assertEquals("rid-gap", secGap.get("rule_id"));
        assertEquals(9, secGap.get("rule_number"));
        assertEquals(gapRule, secGap.get("rule_name"));
        assertEquals(gapSection, secGap.get("section_name"));
        assertEquals(2, secGap.get("range_count"));
        assertNull(secGap.get("unassigned_private_ranges"));
        String secJson = json(secResp);
        for (String range : ranges) assertFalse(secJson.contains(range), "security_admin summary leaked a range");

        // compliance_admin (zone_matrix_zones_read and, since module structure step 2, policy_read): sees range_count and
        // raw names like security_admin, never ranges.
        var compResp = controller.summary(null, null, null, request(false, RoleToken.COMPLIANCE_ADMIN));
        assertEquals(200, compResp.getStatusCode().value());
        var compGap = (Map<?, ?>) ((List<?>) ((Map<?, ?>) compResp.getBody()).get("zone_definition_gaps")).get(0);
        assertEquals(2, compGap.get("range_count"));
        assertNull(compGap.get("unassigned_private_ranges"));
        assertEquals(gapRule, compGap.get("rule_name"));
        String compJson = json(compResp);
        for (String range : ranges) assertFalse(compJson.contains(range), "compliance_admin summary leaked a range");

        // a caller without policy_read (synthetic; no built-in role is one any more) and replay_viewer (aiview, even with
        // admin binding): unassigned_private_ranges == null, range_count present, masked names, zero raw values.
        for (var reqSupplier : List.<java.util.function.Supplier<MockHttpServletRequest>>of(
                () -> request(false, NO_POLICY_READ),
                () -> request(true, RoleToken.REPLAY_VIEWER),
                () -> request(true, RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN))) {
            var resp = controller.summary(null, null, null, reqSupplier.get());
            assertEquals(200, resp.getStatusCode().value());
            var gap = (Map<?, ?>) ((List<?>) ((Map<?, ?>) resp.getBody()).get("zone_definition_gaps")).get(0);
            assertEquals(2, gap.get("range_count"));
            assertNull(gap.get("unassigned_private_ranges"));
            String body = json(resp);
            for (String planted : List.of(gapRule, gapSection, POLICY_NAME, "192.0.2.", "2001:db8:")) {
                assertFalse(body.contains(planted), "body leaked " + planted);
            }
        }
        verify(repository, never()).recordAccess(anyString(), anyString(), anyString());
    }

    @Test
    void summaryDoesNotAcceptARawRangeOptIn() throws Exception {
        var req = request(false, RoleToken.SECURITY_ADMIN);
        req.addParameter("include_witnesses", "true");
        var response = controller.summary(null, null, null, req);
        assertEquals(400, response.getStatusCode().value());
        assertTrue(json(response).contains("UNKNOWN_PARAMETER"));
        verify(repository, never()).recordAccess(anyString(), anyString(), anyString());
    }

    @Test
    void zm37_theControllerHasNoRouteThatMutatesOrDeletesARunOrAFinding() {
        for (Method m : ZoneMatrixController.class.getDeclaredMethods()) {
            assertNull(m.getAnnotation(DeleteMapping.class), m.getName());
            assertNull(m.getAnnotation(PatchMapping.class), m.getName());
            for (String path : paths(m)) {
                // the one exception: POST /api/v2/zone-matrix/runs starts a new run (section 5.1) and changes no existing one
                if (path.equals("/api/v2/zone-matrix/runs") && m.getAnnotation(PostMapping.class) != null) continue;
                boolean touchesRunsOrFindings = path.contains("/runs") || path.contains("/findings") || path.contains("/summary");
                if (touchesRunsOrFindings) assertNotNull(m.getAnnotation(GetMapping.class), path + " must be GET only");
            }
        }
    }

    private static List<String> paths(Method m) {
        if (m.getAnnotation(GetMapping.class) != null) return List.of(m.getAnnotation(GetMapping.class).value());
        if (m.getAnnotation(PostMapping.class) != null) return List.of(m.getAnnotation(PostMapping.class).value());
        if (m.getAnnotation(PutMapping.class) != null) return List.of(m.getAnnotation(PutMapping.class).value());
        return List.of();
    }
}
