package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.change.StoredPolicyEditPlanner;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** The merge preview over the real merge analysis of a stored policy. Synthetic data only. */
class PolicyMergePreviewControllerTest {

    private static final String AT = "2026-10-09T12:00:00Z";
    private static final String FIRST = "11111111-0000-4000-8000-000000000001", SECOND = "22222222-0000-4000-8000-000000000001";

    private final TransactionBoundary database = mock(TransactionBoundary.class);
    private final PolicyQueryService policies = spy(new PolicyQueryService(database, new ObjectMapper(),
            new TopologyNamePseudonymizer(new byte[32]), null, new SubnetPreservingIpMasker(new byte[32])));
    private final PolicyMergePreviewController controller = new PolicyMergePreviewController(policies, new PolicyBulkhead(),
            new StoredPolicyEditPlanner(), () -> EditFormats.DEFAULTS);

    @BeforeEach
    void setUp() {
        stored(snapshot("CP", "net-servers"));
        doReturn(List.of(new CpObjectInventory("mgr-1", "domain-1", "hosts", AT, "RESOLVED", "", List.of(), 1, 0)))
                .when(policies).objectInventories("mgr-1", "domain-1");
    }

    private void stored(PolicySnapshot snapshot) {
        doReturn(Optional.of(snapshot)).when(policies).find("p1");
    }

    /** Two adjacent rules that differ in source; the second one's destination is given. */
    private static PolicySnapshot snapshot(String vendor, String secondDestination) {
        var objects = new LinkedHashMap<String, PolicySnapshot.PolicyObject>();
        object(objects, "any", "Any", "any");
        object(objects, "targets", "Policy Targets", "gateway");
        object(objects, "c1", "client-1", "address", "ipv4-address: 198.51.100.1");
        object(objects, "c2", "client-2", "address", "ipv4-address: 198.51.100.2");
        object(objects, "net-servers", "net-servers", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object(objects, "s1", "server-1", "address", "ipv4-address: 203.0.113.1");
        object(objects, "https", "https", "service", "protocol: tcp", "port: 443");
        var metadata = new PolicySnapshot.Metadata("p1", "mgr-1", "MGR-ALPHA", vendor, "domain-1", "DOM-ALPHA", "POL-ALPHA", AT,
                "artefact", List.of());
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("s1", "Network", "CP access layer", null,
                List.of(rule("r1", FIRST, 1, "c1", "net-servers"), rule("r2", SECOND, 2, "c2", secondDestination)))), objects);
    }

    private static PolicySnapshot.Rule rule(String id, String uid, int number, String source, String destination) {
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("install-on", List.of("targets"));
        for (String column : List.of("time", "vpn", "content")) extras.put(column, List.of("any"));
        extras.put("layer-name", List.of("Network"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        return new PolicySnapshot.Rule(id, uid, number, "RULE-" + number, true, cell(source), cell(destination), cell("https"),
                cell("any"), "Accept", "Log", "old text", extras);
    }

    private static PolicySnapshot.Cell cell(String id) {
        return new PolicySnapshot.Cell(List.of(id), false);
    }

    private static void object(Map<String, PolicySnapshot.PolicyObject> objects, String id, String name, String type,
            String... values) {
        objects.put(id, new PolicySnapshot.PolicyObject(id, name, type, List.of(), List.of(values), "RESOLVED"));
    }

    private static String insight() {
        return PolicySnapshot.ref("insight", "p1", "I5", "r1", "r2");
    }

    private static Map<String, Object> body(String insightId, String number) {
        var body = new LinkedHashMap<String, Object>();
        body.put("insightId", insightId);
        body.put("requestNumber", number);
        return body;
    }

    private ResponseEntity<?> ask(Map<String, Object> body, boolean masked) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/merge-preview");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        return controller.preview("p1", body, request);
    }

    private static void assertRefused(int status, String code, ResponseEntity<?> response) {
        assertEquals(status, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals(code, ((Map<?, ?>) response.getBody()).get("code"));
    }

    @Test
    void theInsightOfTheScreenGivesThePlanAndNothingIsWritten() {
        var shown = policies.insights(snapshot("CP", "net-servers"), 0, "I5", "", 90).body();
        assertTrue(shown.toString().contains(insight()), "the id the insights route gives");
        var asked = body(insight(), "OCO123456");
        asked.put("collectedAt", AT);
        clearInvocations(database);

        var response = ask(asked, false);

        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals("no-store", response.getHeaders().getCacheControl());
        var answer = ((PolicyResponse) response.getBody()).body();
        assertEquals("CP", answer.get("vendor"));
        assertEquals(Map.of("id", "p1", "name", "POL-ALPHA"), answer.get("policy"));
        assertEquals(AT, answer.get("dataTime"));
        assertEquals(Map.of("available", false, "reason", "MERGE_WRITING_OFF"), answer.get("writing"));
        var plan = (Map<?, ?>) answer.get("plan");
        assertEquals("PROVEN", plan.get("state"), plan.toString());
        var rule = (Map<?, ?>) plan.get("rule");
        assertEquals("OCO-11111111-1", rule.get("name"));
        assertEquals("OCO123456", rule.get("comment"));
        assertEquals(2, ((List<?>) rule.get("source")).size());
        assertEquals(List.of(FIRST, SECOND),
                ((List<?>) plan.get("oldRules")).stream().map(old -> ((Map<?, ?>) old).get("uid")).toList());
        verifyNoInteractions(database);
    }

    @Test
    void theMaskedViewIsRefusedBeforeAnythingIsRead() {
        assertRefused(403, "ADMIN_REQUIRED", ask(body(insight(), "OCO123456"), true));
        verify(policies, never()).find(any());
    }

    @Test
    void aChangedPolicyAndAFindingThatIsGoneAreSaid() {
        var asked = body(insight(), "OCO123456");
        asked.put("collectedAt", "2026-10-08T12:00:00Z");
        assertRefused(409, "POLICY_CHANGED", ask(asked, false));

        // The second rule now differs in two cells, so the analysis no longer offers the pair.
        stored(snapshot("CP", "s1"));
        assertRefused(409, "INSIGHT_GONE", ask(body(insight(), "OCO123456"), false));
        doReturn(Optional.empty()).when(policies).find("p1");
        assertRefused(404, "POLICY_NOT_FOUND", ask(body(insight(), "OCO123456"), false));
    }

    @Test
    void aNarrowRuleAboveItsWideRuleHasNoMergePreview() {
        var base = snapshot("CP", "net-servers");
        var objects = new LinkedHashMap<>(base.objects());
        object(objects, "h5", "server-5", "address", "ipv4-address: 192.0.2.5");
        stored(new PolicySnapshot(base.metadata(), List.of(new PolicySnapshot.Section("s1", "Network", "CP access layer", null,
                List.of(rule("r1", FIRST, 1, "c1", "h5"), rule("r2", SECOND, 2, "c1", "net-servers")))), objects));
        assertRefused(409, "INSIGHT_GONE", ask(body(insight(), "OCO123456"), false));
    }

    @Test
    void anotherVendorIsRefused() {
        stored(snapshot("PAN", "net-servers"));
        assertRefused(409, "NOT_CHECK_POINT", ask(body(insight(), "OCO123456"), false));
    }

    @Test
    void anUnreadableRequestIsRefused() {
        assertRefused(400, "MERGE_REQUEST_INVALID", ask(null, false));
        assertRefused(400, "MERGE_REQUEST_INVALID", ask(body("", "OCO123456"), false));
        var more = body(insight(), "OCO123456");
        more.put("ruleIds", new ArrayList<>(List.of("r1", "r2")));
        assertRefused(400, "MERGE_REQUEST_INVALID", ask(more, false));
        for (String number : List.of("", "has space", "x".repeat(41))) {
            assertRefused(400, "REQUEST_NUMBER_INVALID", ask(body(insight(), number), false));
        }
    }

    // ---- the job route ----

    private final RuleWriteJobs jobs = mock(RuleWriteJobs.class);

    private Object writing(AuthzOutcome outcome) {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluateAny(eq("person"), anySet(), any())).thenReturn(new RbacEvaluator.Decision(outcome,
                Optional.empty(), Optional.empty(), Optional.empty()));
        controller.setRuleWriteJobs(jobs);
        controller.setRbac(rbac);
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/merge-preview");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "person");
        var response = controller.preview("p1", body(insight(), "OCO123456"), request);
        assertEquals(200, response.getStatusCode().value(), String.valueOf(response.getBody()));
        return ((PolicyResponse) response.getBody()).body().get("writing");
    }

    @Test
    void thePreviewSaysWhetherAJobCanBeMadeAndWhyNot() {
        assertEquals(Map.of("available", false, "reason", "NOT_PERMITTED"), writing(AuthzOutcome.DENIED));
        verify(jobs, never()).whyNoMerge(any(), any());

        when(jobs.whyNoMerge("mgr-1", "DOM-ALPHA")).thenReturn("TARGET_NOT_PERMITTED");
        assertEquals(Map.of("available", false, "reason", "TARGET_NOT_PERMITTED"), writing(AuthzOutcome.PERMITTED));

        when(jobs.whyNoMerge("mgr-1", "DOM-ALPHA")).thenReturn(null);
        assertEquals(Map.of("available", true), writing(AuthzOutcome.PERMITTED));
    }

    private ResponseEntity<?> order(Map<String, Object> body, boolean masked, AuthzOutcome outcome) {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluateAny(eq("person"), anySet(), any())).thenReturn(new RbacEvaluator.Decision(outcome,
                Optional.empty(), Optional.empty(), Optional.empty()));
        controller.setRuleWriteJobs(jobs);
        controller.setRbac(rbac);
        when(jobs.createMerge(any(), any(), any(), any(), any()))
                .thenReturn(new RuleWriteJobs.Answer(201, Map.of("jobId", "job-1")));
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/merge-job");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "person");
        return controller.job("p1", body, request);
    }

    private RuleWriteJobs.Settings askedSettings() {
        var order = ArgumentCaptor.forClass(MergeOrder.class);
        var settings = ArgumentCaptor.forClass(RuleWriteJobs.Settings.class);
        verify(jobs).createMerge(order.capture(), any(), any(), any(), settings.capture());
        assertEquals(List.of("r1", "r2"), order.getValue().ruleIds(), "the rules come from the finding");
        assertEquals("source", order.getValue().differingCell());
        assertEquals("OCO123456", order.getValue().requestNumber());
        clearInvocations(jobs);
        return settings.getValue();
    }

    @Test
    void theJobIsMadeFromTheFindingAndIsARehearsalUnlessSaidOtherwise() {
        var response = order(body(insight(), "OCO123456"), false, AuthzOutcome.PERMITTED);
        assertEquals(201, response.getStatusCode().value(), String.valueOf(response.getBody()));
        assertEquals("job-1", ((PolicyResponse) response.getBody()).body().get("jobId"));
        assertEquals(new RuleWriteJobs.Settings(null, null, true, "person"), askedSettings());

        var real = body(insight(), "OCO123456");
        real.put("rehearsal", false);
        real.put("name", "Merge for tango");
        order(real, false, AuthzOutcome.PERMITTED);
        assertEquals(new RuleWriteJobs.Settings("Merge for tango", null, false, "person"), askedSettings());
    }

    @Test
    void noJobWithoutThePermissionOfARuleChangeJobAndNeverFromTheMaskedView() {
        assertRefused(403, "ADMIN_REQUIRED", order(body(insight(), "OCO123456"), true, AuthzOutcome.PERMITTED));
        assertRefused(403, "ADMIN_REQUIRED", order(body(insight(), "OCO123456"), false, AuthzOutcome.DENIED));
        verify(jobs, never()).createMerge(any(), any(), any(), any(), any());
        verify(policies, never()).find(any());
    }

    @Test
    void aJobRequestHoldsNothingButTheFindingAndTheChoices() {
        for (var wrong : List.of(Map.entry("ruleIds", (Object) List.of("r1")), Map.entry("position", (Object) "top"),
                Map.entry("rehearsal", (Object) "no"), Map.entry("name", (Object) 5))) {
            var asked = body(insight(), "OCO123456");
            asked.put(wrong.getKey(), wrong.getValue());
            assertRefused(400, "MERGE_REQUEST_INVALID", order(asked, false, AuthzOutcome.PERMITTED));
        }
        var old = body(insight(), "OCO123456");
        old.put("collectedAt", "2026-10-08T12:00:00Z");
        assertRefused(409, "POLICY_CHANGED", order(old, false, AuthzOutcome.PERMITTED));
        verify(jobs, never()).createMerge(any(), any(), any(), any(), any());
    }
}
