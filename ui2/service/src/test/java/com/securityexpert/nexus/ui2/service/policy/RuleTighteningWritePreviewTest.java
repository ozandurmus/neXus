package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.change.PanFixture;
import com.securityexpert.nexus.ui2.service.change.StoredPolicyEditPlanner;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

/** PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2: the preview of what writing narrower rules would do. */
class RuleTighteningWritePreviewTest {
    private static final String AT = "2026-10-09T12:00:00Z";
    private static final String RULE_UID = "11111111-0000-4000-8000-000000000001";
    private static final String MAPPING = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\","
            + "\"rule\":\"rule\",\"time\":\"time\",\"action\":\"action\",\"ruleId\":\"r1\",\"practical\":\"true\"";
    private static final String HEADER = "src,dst,port,proto,rule,time,action\n";
    private static final String ROWS = row("198.51.100.10", "192.0.2.10", "2026-10-01T10:00:00Z")
            + row("198.51.100.20", "192.0.2.10", "2026-10-02T10:00:00Z");

    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final OfflineAnalysisService analyses = mock(OfflineAnalysisService.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private final OfflineAnalysisController controller = new OfflineAnalysisController(policies, analyses, rbac);

    private static String row(String source, String destination, String time) {
        return source + "," + destination + ",443,tcp," + RULE_UID + "," + time + ",accept\n";
    }

    @BeforeEach
    void setUp() {
        controller.setEditPlanner(new StoredPolicyEditPlanner());
        decide(AuthzOutcome.PERMITTED);
        when(policies.find("p1")).thenReturn(Optional.of(snapshot("198.51.100.0")));
        var lists = new ArrayList<CpObjectInventory>();
        for (String type : List.of("hosts", "networks", "address-ranges", "services-tcp", "services-udp")) {
            lists.add(new CpObjectInventory("mgr-1", "domain-1", type, AT, "RESOLVED", "", List.of(), 1, 0));
        }
        when(policies.objectInventories("mgr-1", "domain-1")).thenReturn(lists);
    }

    private void decide(AuthzOutcome outcome) {
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenReturn(
                new RbacEvaluator.Decision(outcome, Optional.of("test"), Optional.empty(), Optional.empty()));
    }

    private static PolicySnapshot snapshot(String users) {
        var objects = new LinkedHashMap<String, PolicySnapshot.PolicyObject>();
        object(objects, "any", "Any", "any");
        object(objects, "targets", "Policy Targets", "gateway");
        object(objects, "net-users", "net-users", "address", "subnet4: " + users, "mask-length4: 24");
        object(objects, "net-servers", "net-servers", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object(objects, "svc-low", "low-ports", "service", "protocol: tcp", "port: 1-1024");
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("install-on", List.of("targets"));
        extras.put("time", List.of("any"));
        extras.put("vpn", List.of("any"));
        extras.put("content", List.of("any"));
        extras.put("layer-name", List.of("Network"));
        extras.put("last-modified", List.of("2026-09-01T00:00:00Z"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        var rule = new PolicySnapshot.Rule("r1", RULE_UID, 7, "wide-rule", true, cell("net-users"), cell("net-servers"),
                cell("svc-low"), cell("any"), "Accept", "Log", "old text", extras);
        var metadata = new PolicySnapshot.Metadata("p1", "mgr-1", "MGR-ALPHA", "CP", "domain-1", "DOM-ALPHA", "POL-ALPHA", AT,
                "artefact", List.of());
        return new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("s1", "Network", "CP access layer", null, List.of(rule))), objects);
    }

    private static PolicySnapshot.Cell cell(String id) {
        return new PolicySnapshot.Cell(List.of(id), false);
    }

    private static void object(Map<String, PolicySnapshot.PolicyObject> objects, String id, String name, String type,
            String... values) {
        objects.put(id, new PolicySnapshot.PolicyObject(id, name, type, List.of(), List.of(values), "RESOLVED"));
    }

    private static MockHttpServletRequest request(boolean masked, String mapping, String rows) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/rule-tightening/write-preview");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        String content = "--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping
                + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\"\r\n"
                + "Content-Type: text/csv\r\n\r\n" + HEADER + rows + "\r\n--SyntheticBoundary--\r\n";
        request.setContent(content.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    private static Map<?, ?> body(ResponseEntity<?> response) {
        return ((PolicyResponse) response.getBody()).body();
    }

    /** The digest the narrowing answer gives, which the page sends back. */
    private String analysed() {
        var response = controller.tighten("p1", request(false, MAPPING + "}", ROWS));
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        return (String) body(response).get("levelsSha256");
    }

    private static String mapping(String level, String positions, String requestNumber, String digest, String more) {
        return MAPPING + ",\"level\":\"" + level + "\",\"positions\":\"" + positions + "\",\"requestNumber\":\""
                + requestNumber + "\",\"resultSha256\":\"" + digest + "\"" + more + "}";
    }

    private ResponseEntity<?> preview(String mapping, String rows) {
        return controller.writePreview("p1", request(false, mapping, rows));
    }

    private void assertRefused(int status, String code, ResponseEntity<?> response) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, ((Map<?, ?>) response.getBody()).get("code"));
    }

    @Test
    void everyLevelGivesAPlanAndNothingIsStoredOrWritten() {
        String digest = analysed();
        for (String level : List.of("EXACT", "EXACT_CLEAN", "PRACTICAL", "FEWEST")) {
            var response = preview(mapping(level, "1", "OCO123456", digest, ""), ROWS);
            assertEquals(200, response.getStatusCode().value(), level + " " + response.getBody());
            assertEquals("no-store", response.getHeaders().getCacheControl());
            var body = body(response);
            assertEquals("CP", body.get("vendor"), level);
            assertEquals(Map.of("id", "p1", "name", "POL-ALPHA"), body.get("policy"));
            assertEquals("Network", body.get("layer"));
            assertEquals(AT, body.get("dataTime"));
            assertEquals(level, body.get("level"));
            assertEquals(RULE_UID, ((Map<?, ?>) body.get("anchor")).get("uid"));
            assertEquals(Map.of("available", false, "reason", "NOT_PERMITTED"), body.get("writing"));
            var plan = (Map<?, ?>) body.get("plan");
            assertEquals(List.of(), plan.get("refusals"), level);
            var rule = (Map<?, ?>) ((List<?>) plan.get("rules")).get(0);
            assertEquals("TO_WRITE", rule.get("state"), level);
            assertEquals("OCO123456", rule.get("comment"));
            var notWider = (Map<?, ?>) rule.get("notWider");
            assertEquals("INSIDE", notWider.get("state"), level);
            assertNull(notWider.get("cell"), level);
            assertEquals("Every part of the new rule is inside the old rule.", notWider.get("reason"));
            assertEquals(Map.of("state", "INSIDE", "inside", 1, "wider", 0, "cannotTell", 0), plan.get("notWider"), level);
            assertTrue(plan.get("newObjects").toString().contains("H_192.0.2.10"), plan.toString());
            assertEquals("old text TO-NARROW", ((Map<?, ?>) ((List<?>) plan.get("labels")).get(0)).get("comment"));
        }
        verifyNoInteractions(analyses);
    }

    /** A Palo Alto plan is shown from the stored policy; writing it is answered as not switched on. */
    @Test
    void aPaloAltoPolicyGetsThePlanAndNoWriting() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        when(policies.find("p1")).thenReturn(Optional.of(snapshot));
        when(policies.panoramaPlanObjects(any())).thenReturn(panorama.objects());
        controller.setRuleWriteJobs((order, stored, inventories, names, labels, settings) -> null);
        String mapping = MAPPING.replace("\"r1\"", "\"" + PanFixture.anchor(snapshot).id() + "\"");
        var analysed = controller.tighten("p1", request(false, mapping + "}", ROWS));
        assertEquals(200, analysed.getStatusCode().value(), String.valueOf(analysed.getBody()));
        String digest = (String) body(analysed).get("levelsSha256");

        var response = preview(mapping + ",\"level\":\"EXACT\",\"positions\":\"1\",\"requestNumber\":\"OCO123456\","
                + "\"resultSha256\":\"" + digest + "\"}", ROWS);

        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        var body = body(response);
        assertEquals("PAN", body.get("vendor"));
        assertEquals("Pre rules", body.get("layer"));
        var writing = (Map<?, ?>) body.get("writing");
        assertEquals(false, writing.get("available"));
        assertEquals("PAN_NOT_SWITCHED_ON", writing.get("reason"));
        var plan = (Map<?, ?>) body.get("plan");
        assertEquals(List.of(), plan.get("refusals"));
        var rule = (Map<?, ?>) ((List<?>) plan.get("rules")).get(0);
        assertEquals("TO_WRITE", rule.get("state"));
        assertEquals("INSIDE", ((Map<?, ?>) rule.get("notWider")).get("state"));
        assertTrue(plan.get("newObjects").toString().contains("H_192.0.2.10"), plan.toString());
        verify(policies, never()).objectInventories(anyString(), anyString());
        verifyNoInteractions(analyses);
    }

    @Test
    void thePreviewSaysWhetherThisPersonMayMakeTheJob() {
        String digest = analysed();
        controller.setRuleWriteJobs((order, stored, inventories, names, labels, settings) -> null);
        var response = preview(mapping("EXACT", "1", "OCO123456", digest, ""), ROWS);
        assertEquals(Map.of("available", true), body(response).get("writing"));
    }

    @Test
    void theStoredFormatsAndLabelTextAreUsed() {
        var names = com.securityexpert.nexus.ui2.platform.policyedit.NameFormats.DEFAULTS;
        controller.setFormats(() -> new com.securityexpert.nexus.ui2.platform.policyedit.EditFormats(
                new com.securityexpert.nexus.ui2.platform.policyedit.NameFormats("HOST-{address}", names.network(),
                        names.service(), names.portRange(), names.addressRange(), names.ruleName()),
                "NARROW-ME", List.of(), List.of()));
        String digest = analysed();
        var plan = (Map<?, ?>) body(preview(mapping("EXACT", "1", "OCO123456", digest, ""), ROWS)).get("plan");
        assertTrue(plan.get("newObjects").toString().contains("HOST-192.0.2.10"), plan.toString());
        assertEquals("old text NARROW-ME", ((Map<?, ?>) ((List<?>) plan.get("labels")).get(0)).get("comment"));
    }

    @Test
    void anotherFileAnotherPolicyOrOtherSwitchesAreRefused() {
        String digest = analysed();
        String mapping = mapping("EXACT", "1", "OCO123456", digest, "");
        assertRefused(409, "RESULT_CHANGED",
                preview(mapping, ROWS + row("198.51.100.30", "192.0.2.11", "2026-10-02T11:00:00Z")));
        assertRefused(409, "RESULT_CHANGED",
                preview(mapping("EXACT", "1", "OCO123456", digest, ",\"practicalOff\":\"RARE_FLOW\""), ROWS));
        assertRefused(409, "RESULT_CHANGED", preview(mapping("EXACT", "1", "OCO123456", "", ""), ROWS));
        when(policies.find("p1")).thenReturn(Optional.of(snapshot("198.51.0.0")));
        assertRefused(409, "RESULT_CHANGED", preview(mapping, ROWS));
        verifyNoInteractions(analyses);
    }

    @Test
    void theChoiceIsCheckedBeforeAnyRuleIsMade() {
        String digest = analysed();
        for (String positions : List.of("9", "0", "1,1", "", "a")) {
            assertRefused(400, "POSITIONS_INVALID", preview(mapping("EXACT", positions, "OCO123456", digest, ""), ROWS));
        }
        for (String number : List.of("", "has space", "x".repeat(41))) {
            assertRefused(400, "REQUEST_NUMBER_INVALID", preview(mapping("EXACT", "1", number, digest, ""), ROWS));
        }
        assertRefused(400, "LEVEL_INVALID", preview(mapping("WIDEST", "1", "OCO123456", digest, ""), ROWS));
        for (String date : List.of(LocalDate.now().toString(), "2026-13-01", "tomorrow")) {
            assertRefused(400, "END_DATE_INVALID",
                    preview(mapping("EXACT", "1", "OCO123456", digest, ",\"endsOn\":\"" + date + "\""), ROWS));
        }
        verifyNoInteractions(analyses);
    }

    @Test
    void anEndDateAfterTodayIsAnsweredByThePlanWhichDoesNotWriteItYet() {
        String digest = analysed();
        var response = preview(mapping("EXACT", "1", "OCO123456", digest,
                ",\"endsOn\":\"" + LocalDate.now().plusDays(30) + "\""), ROWS);
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        var plan = (Map<?, ?>) body(response).get("plan");
        assertEquals(List.of(), plan.get("rules"));
        assertEquals("END_NOT_YET", ((Map<?, ?>) ((List<?>) plan.get("refusals")).get(0)).get("code"));
    }

    @Test
    void theSameUploadMakesAJobWhichIsARehearsalUnlessToldOtherwise() {
        String digest = analysed();
        var made = new ArrayList<com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs.Settings>();
        controller.setRuleWriteJobs((order, stored, inventories, names, labels, settings) -> {
            made.add(settings);
            return new com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs.Answer(201,
                    Map.of("rules", order.operations().size()));
        });

        var response = controller.writeJob("p1", request(false, mapping("EXACT", "1", "OCO123456", digest, ""), ROWS));
        assertEquals(201, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals("no-store", response.getHeaders().getCacheControl());
        controller.writeJob("p1", request(false, mapping("EXACT", "1", "OCO123456", digest,
                ",\"rehearsal\":\"false\",\"name\":\"first\""), ROWS));

        assertEquals(List.of("EXACT", "EXACT"), made.stream().map(m -> m.level()).toList());
        assertEquals(List.of(true, false), made.stream().map(m -> m.rehearsal()).toList());
        assertNull(made.get(0).name());
        assertEquals("first", made.get(1).name());

        String mapping = mapping("EXACT", "1", "OCO123456", digest, "");
        assertEquals(403, controller.writeJob("p1", request(true, mapping, ROWS)).getStatusCode().value());
        decide(AuthzOutcome.DENIED);
        assertEquals(403, controller.writeJob("p1", request(false, mapping, ROWS)).getStatusCode().value());
        assertEquals(2, made.size());
    }

    @Test
    void thePreviewSaysHowOldTheListsItPlansWithAreAndWhoMayRefreshThem() {
        String digest = analysed();
        var lists = new ArrayList<>(policies.objectInventories("mgr-1", "domain-1"));
        lists.set(1, new CpObjectInventory("mgr-1", "domain-1", "networks", "2026-10-08T12:00:00Z", "RESOLVED", "", List.of(), 1, 0));
        // A type the plan does not use, and the Global domain's lists, do not decide the age.
        lists.add(new CpObjectInventory("mgr-1", "domain-1", "times", "2026-01-01T00:00:00Z", "RESOLVED", "", List.of(), 1, 0));
        lists.add(new CpObjectInventory("mgr-1", "Global", "hosts", "2026-01-01T00:00:00Z", "RESOLVED", "", List.of(), 1, 0));
        when(policies.objectInventories("mgr-1", "domain-1")).thenReturn(lists);

        var objectLists = (Map<?, ?>) body(preview(mapping("EXACT", "1", "OCO123456", digest, ""), ROWS)).get("objectLists");
        assertEquals("mgr-1", objectLists.get("sourceId"));
        assertEquals("domain-1", objectLists.get("domainRef"));
        assertEquals("2026-10-08T12:00:00Z", objectLists.get("readAt"));
        assertEquals(true, objectLists.get("canRefresh"));

        when(rbac.evaluateAny(anyString(), eq(com.securityexpert.nexus.ui2.service.security.ActionRegistry.POLICY_COLLECT_ROLES), any()))
                .thenReturn(new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty()));
        lists.removeIf(list -> list.type().equals("services-udp"));
        var unknown = (Map<?, ?>) body(preview(mapping("EXACT", "1", "OCO123456", digest, ""), ROWS)).get("objectLists");
        assertNull(unknown.get("readAt"), "a list that was never read has no age");
        assertEquals(false, unknown.get("canRefresh"));
        assertNull(OfflineAnalysisController.objectListsReadAt("domain-1", List.of(new CpObjectInventory("mgr-1", "domain-1",
                "hosts", AT, "TYPE_INCOMPLETE", "", List.of(), 1, 0))));
    }

    @Test
    void aRoleWithoutThePermissionAMaskedViewAndAnUnknownPolicyGetNoPlan() {
        String mapping = mapping("EXACT", "1", "OCO123456", analysed(), "");
        assertEquals(403, controller.writePreview("p1", request(true, mapping, ROWS)).getStatusCode().value());
        assertEquals(404, controller.writePreview("p2", request(false, mapping, ROWS)).getStatusCode().value());
        decide(AuthzOutcome.DENIED);
        assertEquals(403, preview(mapping, ROWS).getStatusCode().value());
        verify(policies, never()).objectInventories(anyString(), anyString());
        verifyNoInteractions(analyses);
        var upload = request(false, mapping, ROWS);
        assertFalse(new OfflineMultipartConfiguration().multipartResolver().isMultipart(upload),
                "streamed after the gates, never spooled");
    }
}
