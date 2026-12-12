package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DeleteOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyBulkhead;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerAdmin;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** The ledger day route: who may post, the outcome words as status codes, the masked summary and alias reads, and that the actor reaches the audited writes. Synthetic values only. */
class RuleUsageLedgerControllerTest {
    static final String POLICY = "pol-synth-1";
    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final RouLedgerDayIntake intake = mock(RouLedgerDayIntake.class);
    final RouLedgerAdmin admin = mock(RouLedgerAdmin.class);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final RuleUsageLedgerController controller = new RuleUsageLedgerController(policies, intake, admin, rbac, new PolicyBulkhead());
    static final String MAPPING = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"rule\",\"device\":\"gw\",\"time\":\"first\"}";
    static final String CSV = "src,dst,port,proto,rule,gw,first\n192.0.2.8,198.51.100.8,443,tcp,RULE-UUID-1,GW-LOG-1,2026-11-20T01:00:00Z\n";

    static RbacEvaluator.Decision decision(AuthzOutcome outcome) { return new RbacEvaluator.Decision(outcome, Optional.of("test"), Optional.empty(), Optional.empty()); }
    static RouLedgerDayIntake.Result result(Outcome outcome) {
        return new RouLedgerDayIntake.Result(outcome, outcome == Outcome.ACCEPTED || outcome == Outcome.SUPERSEDED || outcome == Outcome.ALREADY_INGESTED ? "upload-0001" : null,
            LocalDate.parse("2026-11-20"), 6, 2, 1, 1, outcome == Outcome.DAY_MISMATCH ? 3 : 0, new java.util.TreeMap<>(Map.of("GATEWAY_NOT_CONFIRMED", 1L)),
            1, 1, 0, true, false, outcome.name());
    }

    @BeforeEach void setUp() throws Exception {
        PolicySnapshot snapshot = mock(PolicySnapshot.class);
        when(policies.find(POLICY)).thenReturn(Optional.of(snapshot));
        when(policies.find("no-such-policy")).thenReturn(Optional.empty());
        // Both the upload role set and the alias role set are asked; the default is a security_admin.
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        when(intake.ingest(anyString(), anyString(), any(), anyMap())).thenReturn(result(Outcome.ACCEPTED));
    }

    MockHttpServletRequest request(String method, String path, boolean masked) {
        var request = new MockHttpServletRequest(method, path);
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        return request;
    }
    MockHttpServletRequest upload(boolean masked, String filename, byte[] data) {
        var request = request("POST", "/api/v2/policy/policies/" + POLICY + "/rule-usage-ledger/uploads", masked);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        var out = new ByteArrayOutputStream();
        byte[] head = ("--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + MAPPING
            + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\nContent-Type: text/csv\r\n\r\n").getBytes(StandardCharsets.UTF_8);
        out.writeBytes(head); out.writeBytes(data); out.writeBytes("\r\n--SyntheticBoundary--\r\n".getBytes(StandardCharsets.UTF_8));
        request.setContent(out.toByteArray());
        return request;
    }
    @SuppressWarnings("unchecked")
    static Map<String, Object> body(org.springframework.http.ResponseEntity<?> response) {
        Object body = response.getBody();
        return body instanceof PolicyResponse p ? p.body() : (Map<String, Object>) body;
    }
    static byte[] gzip(String text) throws Exception {
        var out = new ByteArrayOutputStream();
        try (var gz = new GZIPOutputStream(out)) { gz.write(text.getBytes(StandardCharsets.UTF_8)); }
        return out.toByteArray();
    }

    // ---- upload

    @Test void anAdminUploadAnswersTheOutcomeWordAndCountsOnlyAndTheActorReachesTheAuditedWrite() throws Exception {
        var response = controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8)));
        assertEquals(201, response.getStatusCode().value());
        var body = body(response);
        assertEquals("ACCEPTED", body.get("outcome")); assertEquals("2026-11-20", body.get("day"));
        assertEquals(6L, body.get("rows")); assertEquals(2L, body.get("attributedRows")); assertEquals(1L, body.get("unattributableRows"));
        assertEquals(Map.of("GATEWAY_NOT_CONFIRMED", 1L), body.get("invalidByReason"));
        // The answer carries counts and words: no gateway value, rule value, address, digest or file text.
        String text = body.toString();
        for (String raw : List.of("GW-LOG", "RULE-UUID", "192.0.2", "198.51.100", "digest")) assertFalse(text.contains(raw), raw);
        // The audited ledger write is made in the name of the signed-in actor.
        verify(intake).ingest(eq("synthetic-actor"), eq(POLICY), any(), eq(Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto",
            "rule", "rule", "device", "gw", "time", "first")));
        assertEquals("no-store", response.getHeaders().getCacheControl());
    }

    @Test void aGzipFileIsInflatedBeforeTheIntakeReadsIt() throws Exception {
        var seen = new ArrayList<String>();
        when(intake.ingest(anyString(), anyString(), any(), anyMap())).thenAnswer(call -> {
            seen.add(new String(call.<InputStream>getArgument(2).readAllBytes(), StandardCharsets.UTF_8));
            return result(Outcome.ACCEPTED);
        });
        var response = controller.upload(POLICY, upload(false, "synthetic-day.csv.gz", gzip(CSV)));
        assertEquals(201, response.getStatusCode().value());
        assertEquals(List.of(CSV), seen);
    }

    @Test void aMaskedViewerAndARoleWithoutTheUploadRightsCannotPost() throws Exception {
        assertEquals(403, controller.upload(POLICY, upload(true, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8))).getStatusCode().value());
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8))).getStatusCode().value());
        verify(intake, never()).ingest(anyString(), anyString(), any(), anyMap());
    }

    @Test void theUploadRoleSetIsSecurityAdminAndPolicyEngineer() throws Exception {
        controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8)));
        verify(rbac).evaluateAny(eq("synthetic-actor"), eq(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER)), any());
    }

    @Test void aLimitRefusalCarriesTheClosedLimitWordAndTheValueInForceAndNoOtherAnswerDoes() throws Exception {
        for (var limit : RouLedgerDayIntake.Limit.values()) {
            var refused = new RouLedgerDayIntake.Result(Outcome.LIMIT_EXCEEDED, null, LocalDate.parse("2026-11-20"), 6, 0, 0, 0, 0, Map.of(), 0, 0, 0, false, false,
                "LIMIT_EXCEEDED: " + limit.name() + ": " + RouLedgerDayIntake.SPLIT_ADVICE, false, limit, 1234L);
            when(intake.ingest(anyString(), anyString(), any(), anyMap())).thenReturn(refused);
            var response = controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8)));
            assertEquals(413, response.getStatusCode().value());
            assertEquals(limit.name(), body(response).get("limit")); assertEquals(1234L, body(response).get("limitValue"));
            assertTrue(((String) body(response).get("error")).startsWith("LIMIT_EXCEEDED: " + limit.name()));
        }
        when(intake.ingest(anyString(), anyString(), any(), anyMap())).thenReturn(result(Outcome.ACCEPTED));
        var accepted = body(controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8))));
        assertFalse(accepted.containsKey("limit")); assertFalse(accepted.containsKey("limitValue"));
    }

    @Test void everyOutcomeWordHasItsStatusAndKeepsTheWordInTheBody() throws Exception {
        Map<Outcome, Integer> expected = new LinkedHashMap<>();
        expected.put(Outcome.ACCEPTED, 201); expected.put(Outcome.SUPERSEDED, 201); expected.put(Outcome.ALREADY_INGESTED, 200);
        expected.put(Outcome.DAY_OVERLAP, 409); expected.put(Outcome.DAY_SEALED, 409); expected.put(Outcome.DAY_MISMATCH, 422);
        expected.put(Outcome.LIMIT_EXCEEDED, 413); expected.put(Outcome.NO_COVERED_GATEWAY, 422); expected.put(Outcome.UNREADABLE, 422);
        expected.put(Outcome.MAPPING_INCOMPLETE, 422); expected.put(Outcome.VENDOR_NOT_EVALUABLE, 422); expected.put(Outcome.EMPTY_DAY, 422);
        for (var entry : expected.entrySet()) {
            when(intake.ingest(anyString(), anyString(), any(), anyMap())).thenReturn(result(entry.getKey()));
            var response = controller.upload(POLICY, upload(false, "synthetic-day.csv", CSV.getBytes(StandardCharsets.UTF_8)));
            assertEquals(entry.getValue(), response.getStatusCode().value(), entry.getKey().toString());
            assertEquals(entry.getKey().name(), body(response).get("outcome"));
            assertEquals(entry.getValue() >= 400, body(response).containsKey("error"));
            if (entry.getKey() == Outcome.DAY_MISMATCH) assertEquals(3L, body(response).get("dayMismatchRows"));
        }
    }

    @Test void anUnknownPolicyAndAWrongFileNameAreRefusedBeforeTheIntake() throws Exception {
        var missing = request("POST", "/api/v2/policy/policies/no-such-policy/rule-usage-ledger/uploads", false);
        assertEquals(404, controller.upload("no-such-policy", missing).getStatusCode().value());
        assertEquals(400, controller.upload(POLICY, upload(false, "synthetic-day.txt", CSV.getBytes(StandardCharsets.UTF_8))).getStatusCode().value());
        verify(intake, never()).ingest(anyString(), anyString(), any(), anyMap());
    }

    // ---- summary and aliases

    @Test void theSummaryIsCountsDatesAndWordsAndSaysWhoMayManage() {
        when(admin.summary(POLICY)).thenReturn(new LinkedHashMap<>(Map.of("days", List.of(Map.of("day", "2026-11-20", "rows", 6L)), "daysHeld", 1, "moreDays", 0, "coverage", "UNKNOWN")));
        when(admin.aliasCount(POLICY)).thenReturn(2);
        var admin1 = body(controller.summary(POLICY, request("GET", "/x", false)));
        assertEquals(true, admin1.get("canManage")); assertEquals(true, admin1.get("canConfirmAliases")); assertEquals(2, admin1.get("aliasCount"));
        assertEquals("UNKNOWN", admin1.get("coverage")); assertTrue(admin1.containsKey("limits"));
        var shown = (Map<?, ?>) admin1.get("limits");
        assertEquals(500_000, shown.get("maxAggregates")); assertEquals(1_000, shown.get("maxGatewayValues"));   // the two fixed caps sit next to the settable ones
        var masked = body(controller.summary(POLICY, request("GET", "/x", true)));
        assertEquals(false, masked.get("canManage")); assertEquals(false, masked.get("canConfirmAliases"));
        assertEquals(404, controller.summary("no-such-policy", request("GET", "/x", false)).getStatusCode().value());
    }

    @Test void theSummaryCarriesTheRemovedRulesBlockAndEveryEarlierKey() {
        when(admin.summary(POLICY)).thenReturn(new LinkedHashMap<>(Map.of("days", List.of(Map.of("day", "2026-11-20", "rows", 6L)), "daysHeld", 1, "moreDays", 0, "coverage", "UNKNOWN")));
        var block = Map.<String, Object>of("rules", List.of(Map.of("label", "7 · RULE-SYNTH-OLD", "removedOn", "2026-11-20")), "notShown", 0, "removalRetentionDays", 400);
        when(admin.removedRules(eq(POLICY), any())).thenReturn(block);
        var body = body(controller.summary(POLICY, request("GET", "/x", false)));
        assertEquals(block, body.get("removedRules"));
        for (String key : List.of("days", "daysHeld", "moreDays", "coverage", "canManage", "canConfirmAliases", "aliasCount", "limits")) assertTrue(body.containsKey(key), key);
    }

    @Test void anUnreadableRemovedRulesBlockLeavesTheRestOfTheSummaryAnswering() {
        when(admin.summary(POLICY)).thenReturn(new LinkedHashMap<>(Map.of("days", List.of(), "daysHeld", 0, "moreDays", 0, "coverage", "UNKNOWN")));
        when(admin.removedRules(eq(POLICY), any())).thenReturn(Map.of("unreadable", true));
        var response = controller.summary(POLICY, request("GET", "/x", false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(Map.of("unreadable", true), body(response).get("removedRules"));
        assertEquals("UNKNOWN", body(response).get("coverage"));
    }

    @Test void aMaskedViewerSeesOnlyTheNumberOfAliasesNeverTheirValues() {
        when(admin.aliases(POLICY)).thenReturn(List.of(new GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null)));
        when(admin.aliasCount(POLICY)).thenReturn(1);
        var masked = body(controller.aliases(POLICY, request("GET", "/x", true)));
        assertEquals(1, masked.get("aliasCount")); assertEquals(List.of(), masked.get("aliases"));
        assertFalse(masked.toString().contains("GW-LOG")); assertFalse(masked.toString().contains("device-1"));
        verify(admin, never()).aliases(POLICY);
        var shown = body(controller.aliases(POLICY, request("GET", "/x", false)));
        assertEquals(1, shown.get("aliasCount")); assertTrue(shown.toString().contains("GW-LOG-1"));
    }

    @Test void onlyASecurityAdminConfirmsOrRemovesAnAlias() {
        when(admin.confirmAlias(anyString(), anyString(), anyString(), anyString())).thenReturn(new RouLedgerAdmin.Confirmation(true, "alias-0001"));
        when(admin.removeAlias(anyString(), anyString(), anyString())).thenReturn(true);
        var confirm = controller.confirmAlias(POLICY, Map.of("logValue", "GW-LOG-1", "deviceId", "device-1"), request("POST", "/x", false));
        assertEquals(201, confirm.getStatusCode().value()); assertEquals("alias-0001", body(confirm).get("aliasId"));
        verify(admin).confirmAlias("synthetic-actor", POLICY, "GW-LOG-1", "device-1");
        verify(rbac).evaluateAny(eq("synthetic-actor"), eq(Set.of(RoleToken.SECURITY_ADMIN)), any());
        assertEquals(200, controller.removeAlias(POLICY, Map.of("aliasId", "alias-0001"), request("POST", "/x", false)).getStatusCode().value());
        verify(admin).removeAlias("synthetic-actor", POLICY, "alias-0001");
        // A masked viewer, or a role that is not security_admin, writes nothing.
        assertEquals(403, controller.confirmAlias(POLICY, Map.of("logValue", "GW-LOG-2", "deviceId", "device-1"), request("POST", "/x", true)).getStatusCode().value());
        when(rbac.evaluateAny(anyString(), eq(Set.of(RoleToken.SECURITY_ADMIN)), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.confirmAlias(POLICY, Map.of("logValue", "GW-LOG-2", "deviceId", "device-1"), request("POST", "/x", false)).getStatusCode().value());
        assertEquals(403, controller.removeAlias(POLICY, Map.of("aliasId", "alias-0001"), request("POST", "/x", false)).getStatusCode().value());
        verify(admin).confirmAlias(anyString(), anyString(), anyString(), anyString());
    }

    @Test void anExistingAliasIsNotOverwrittenAndABadValueIsNamed() {
        when(admin.confirmAlias(anyString(), anyString(), eq("GW-LOG-1"), anyString())).thenReturn(new RouLedgerAdmin.Confirmation(false, ""));
        assertEquals(409, controller.confirmAlias(POLICY, Map.of("logValue", "GW-LOG-1", "deviceId", "device-1"), request("POST", "/x", false)).getStatusCode().value());
        when(admin.confirmAlias(anyString(), anyString(), eq(""), anyString())).thenThrow(new IllegalArgumentException("ALIAS_VALUE: a log value of 1 to 512 characters without control characters is required"));
        var bad = controller.confirmAlias(POLICY, Map.of("logValue", "", "deviceId", "device-1"), request("POST", "/x", false));
        assertEquals(400, bad.getStatusCode().value());
        when(admin.removeAlias(anyString(), anyString(), anyString())).thenReturn(false);
        assertEquals(404, controller.removeAlias(POLICY, Map.of("aliasId", "alias-none"), request("POST", "/x", false)).getStatusCode().value());
    }

    // ---- delete one uploaded day

    static final String UPLOAD_ID = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

    @Test void anAdminDeletesOneUploadedDayInTheirOwnNameAndTheAnswerIsTheClosedWord() {
        when(admin.deleteUpload(anyString(), anyString(), anyString())).thenReturn(new RouLedgerAdmin.Deletion(DeleteOutcome.DELETED, true));
        var response = controller.deleteUpload(POLICY, Map.of("uploadId", UPLOAD_ID), request("POST", "/x/uploads/remove", false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(true, body(response).get("deleted")); assertEquals(true, body(response).get("coverageRecomputed"));
        assertEquals("no-store", response.getHeaders().getCacheControl());
        // The audited ledger write is made in the name of the signed-in actor.
        verify(admin).deleteUpload("synthetic-actor", POLICY, UPLOAD_ID);
    }

    @Test void theDeleteRoleSetIsTheUploadRoleSetSecurityAdminAndPolicyEngineer() {
        when(admin.deleteUpload(anyString(), anyString(), anyString())).thenReturn(new RouLedgerAdmin.Deletion(DeleteOutcome.DELETED, false));
        controller.deleteUpload(POLICY, Map.of("uploadId", UPLOAD_ID), request("POST", "/x", false));
        verify(rbac).evaluateAny(eq("synthetic-actor"), eq(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER)), any());
    }

    @Test void aMaskedViewerAndARoleWithoutTheManageRightCannotDelete() {
        assertEquals(403, controller.deleteUpload(POLICY, Map.of("uploadId", UPLOAD_ID), request("POST", "/x", true)).getStatusCode().value());
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.deleteUpload(POLICY, Map.of("uploadId", UPLOAD_ID), request("POST", "/x", false)).getStatusCode().value());
        verify(admin, never()).deleteUpload(anyString(), anyString(), anyString());
    }

    @Test void aManagerDeletesTheObservedValueSetsInTheirOwnNameAndTheAnswerCarriesTheNumber() {
        when(admin.deleteValueSets(anyString(), anyString())).thenReturn(3L);
        var response = controller.deleteValueSets(POLICY, request("POST", "/x/value-sets/remove", false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(true, body(response).get("deleted")); assertEquals(3L, body(response).get("valueSetsDeleted"));
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verify(admin, times(1)).deleteValueSets("synthetic-actor", POLICY);
    }

    @Test void nothingHeldIsANormalAnswerOfZero() {
        when(admin.deleteValueSets(anyString(), anyString())).thenReturn(0L);
        var response = controller.deleteValueSets(POLICY, request("POST", "/x", false));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(0L, body(response).get("valueSetsDeleted"));
    }

    @Test void aMaskedViewerAndARoleWithoutTheManageRightCannotDeleteValueSetsAndAnUnknownPolicyIs404() {
        assertEquals(403, controller.deleteValueSets(POLICY, request("POST", "/x", true)).getStatusCode().value());
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        var denied = controller.deleteValueSets(POLICY, request("POST", "/x", false));
        assertEquals(403, denied.getStatusCode().value()); assertEquals("ADMIN_REQUIRED", body(denied).get("error"));
        verify(admin, never()).deleteValueSets(anyString(), anyString());
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        var missing = controller.deleteValueSets("no-such-policy", request("POST", "/x", false));
        assertEquals(404, missing.getStatusCode().value()); assertEquals("POLICY_NOT_FOUND", body(missing).get("error"));
        verify(admin, never()).deleteValueSets(anyString(), anyString());
    }

    @Test void theSummaryPassesTheValueSetCountThrough() {
        var summary = new LinkedHashMap<String, Object>(Map.of("days", List.of(), "daysHeld", 0, "moreDays", 0, "coverage", "UNKNOWN"));
        summary.put("valueSetsHeld", 5L);
        when(admin.summary(POLICY)).thenReturn(summary);
        assertEquals(5L, body(controller.summary(POLICY, request("GET", "/x", false))).get("valueSetsHeld"));
    }

    @Test void theClosedRefusalsOfADelete() {
        when(admin.deleteUpload(anyString(), anyString(), eq(UPLOAD_ID))).thenReturn(new RouLedgerAdmin.Deletion(DeleteOutcome.DAY_SEALED, false));
        var sealed = controller.deleteUpload(POLICY, Map.of("uploadId", UPLOAD_ID), request("POST", "/x", false));
        assertEquals(409, sealed.getStatusCode().value()); assertEquals("DAY_SEALED", body(sealed).get("error"));
        when(admin.deleteUpload(anyString(), anyString(), eq("cccccccc-cccc-4ddd-8eee-ffffffffffff"))).thenReturn(new RouLedgerAdmin.Deletion(DeleteOutcome.NOT_FOUND, false));
        var missing = controller.deleteUpload(POLICY, Map.of("uploadId", "cccccccc-cccc-4ddd-8eee-ffffffffffff"), request("POST", "/x", false));
        assertEquals(404, missing.getStatusCode().value()); assertEquals("UPLOAD_NOT_FOUND", body(missing).get("error"));
        var noPolicy = controller.deleteUpload("no-such-policy", Map.of("uploadId", UPLOAD_ID), request("POST", "/x", false));
        assertEquals(404, noPolicy.getStatusCode().value()); assertEquals("POLICY_NOT_FOUND", body(noPolicy).get("error"));
        assertEquals(400, controller.deleteUpload(POLICY, Map.of(), request("POST", "/x", false)).getStatusCode().value());
        assertEquals(400, controller.deleteUpload(POLICY, Map.of("uploadId", ""), request("POST", "/x", false)).getStatusCode().value());
    }
}
