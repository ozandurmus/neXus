package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.platform.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.security.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * ROU ledger amendment D17: an upload is attributed to the stored policy that holds each row's rule identity; nothing is selected.
 * Every identity here is synthetic. The firewall name column is deliberately varied in the PAN cases: it is never read.
 */
class OfflineRuleBindingTest {
    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final OfflineAnalysisService analyses = mock(OfflineAnalysisService.class);
    final RbacEvaluator rbac = mock(RbacEvaluator.class);
    final DeviceRepository devices = mock(DeviceRepository.class);
    final OfflineRuleBinder binder = new OfflineRuleBinder(policies);
    final OfflineAnalysisController controller = new OfflineAnalysisController(policies, analyses, rbac, new PolicyBulkhead(), binder);
    final List<Metadata> stored = new ArrayList<>();
    final Map<String, PolicySnapshot> snapshots = new HashMap<>();
    static final String HEADER = "src,dst,port,proto,rule,layer,serial,name,count\r\n";
    static final String MAPPING = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"rule\",\"count\":\"count\"}";
    static final String MAPPING_LAYER = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"rule\",\"layer\":\"layer\",\"count\":\"count\"}";
    static final String MAPPING_DEVICE = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"rule\",\"device\":\"serial\",\"count\":\"count\"}";
    static final String MAPPING_NO_RULE = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\"}";
    final List<String> savedPolicies = new ArrayList<>();
    final List<Map<String, Object>> savedResults = new ArrayList<>();

    @BeforeEach void setUp() {
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenReturn(new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty()));
        when(policies.storedCatalog()).thenAnswer(call -> List.copyOf(stored));
        when(policies.find(anyString())).thenAnswer(call -> Optional.ofNullable(snapshots.get(call.<String>getArgument(0))));
        when(analyses.save(anyString(), anyString(), anyString(), anyMap())).thenAnswer(call -> {
            savedPolicies.add(call.getArgument(0)); savedResults.add(call.getArgument(3)); return "analysis-" + savedPolicies.size();
        });
        when(devices.listNameIdentities()).thenReturn(List.of());
        when(devices.listPanSerials()).thenReturn(List.of(new DeviceRepository.PanSerial("SN-SYNTH-1", "device-1"), new DeviceRepository.PanSerial("SN-SYNTH-2", "device-2")));
        binder.setDeviceRepository(devices);
    }

    /** One stored policy; {@code layer} puts its rules at the top level of that layer (Check Point), otherwise a Palo Alto scope section. */
    void policy(String id, String vendor, String container, String name, String collected, String layer, List<Target> targets, String... uuids) {
        var any = new Cell(List.of("any"), false);
        var rules = new ArrayList<Rule>();
        for (int i = 0; i < uuids.length; i++)
            rules.add(new Rule("rule-" + id + "-" + i, uuids[i], i + 1, "RULE-SYNTH-" + i, true, any, any, any, any, "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any"))));
        var meta = new Metadata(id, "source-1", "MGR-SYNTH", vendor, "container-" + container, container, name, collected, "a", targets);
        var section = new Section(layer == null ? ref(id, "Shared", "pre-rulebase") : ref(id, layer, ""), "Pre rules", "Shared", null, rules);
        stored.add(meta);
        snapshots.put(id, new PolicySnapshot(meta, List.of(section), Map.of("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"))));
    }

    static String row(String rule, String layer, String serial, String name, int count) {
        return "192.0.2.8,198.51.100.8,443,tcp," + rule + "," + layer + "," + serial + "," + name + "," + count + "\r\n";
    }
    MockHttpServletRequest request(boolean masked, String mapping, String data) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/offline-analyses");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        String content = "--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping
            + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\"\r\nContent-Type: text/csv\r\n\r\n" + data
            + "\r\n--SyntheticBoundary--\r\n";
        request.setContent(content.getBytes(StandardCharsets.UTF_8)); return request;
    }
    @SuppressWarnings("unchecked")
    Map<String, Object> bodyOf(org.springframework.http.ResponseEntity<?> response) { return (Map<String, Object>) ((PolicyResponse) response.getBody()).body(); }
    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    static long number(Object value) { return ((Number) value).longValue(); }
    long policyFlows(int saved) { return number(map(savedResults.get(saved).get("binding")).get("policyFlows")); }
    Map<String, Object> binding(Map<String, Object> body) { return map(body.get("binding")); }
    long rows(Map<String, Object> body, String outcome) { return number(map(binding(body).get("rows")).get(outcome)); }
    long flows(Map<String, Object> body, String outcome) { return number(map(binding(body).get("flows")).get(outcome)); }

    @Test void oneUploadOfOnePolicyIsBoundWithoutAnySelection() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var response = controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "", "FW-TANGO-04", 5) + row("uid-a1", "", "", "FW-JULIET-06", 7)));
        assertEquals(201, response.getStatusCode().value());
        var body = bodyOf(response);
        assertEquals(List.of("cp-a"), savedPolicies);
        assertEquals(12L, flows(body, "RESOLVED"));
        assertEquals(2L, rows(body, "RESOLVED"));
        assertEquals(12L, policyFlows(0));
        assertEquals(body.get("uploadId"), map(savedResults.get(0).get("binding")).get("uploadId"));
    }

    @Test void oneFileSpanningTwoPoliciesBecomesTwoAnalysesSharingOneUploadId() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        policy("cp-b", "CP", "DOM-B", "PKG-B", "2026-11-01T00:00:00Z", "layer-2", List.of(), "uid-b1");
        var response = controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "", "x", 3) + row("uid-b1", "", "", "x", 9) + row("uid-a1", "", "", "x", 1)));
        assertEquals(201, response.getStatusCode().value());
        var body = bodyOf(response);
        assertEquals(List.of("cp-b", "cp-a"), savedPolicies, "the policy with more flows comes first");
        assertEquals(2, ((List<?>) body.get("analyses")).size());
        assertEquals(savedResults.get(0).get("binding") instanceof Map<?, ?> m ? m.get("uploadId") : null, map(savedResults.get(1).get("binding")).get("uploadId"));
        assertEquals(3L, rows(body, "RESOLVED"));
        assertEquals(4L, policyFlows(1));
        assertEquals(9L, policyFlows(0));
    }

    @Test void aRuleInNoStoredPolicyIsCountedAndNeverAttributed() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "", "x", 2) + row("uid-unknown", "", "", "x", 6) + row("", "", "", "x", 1))));
        assertEquals(1L, rows(body, "RULE_NOT_IN_ANY_SNAPSHOT"));
        assertEquals(6L, flows(body, "RULE_NOT_IN_ANY_SNAPSHOT"));
        assertEquals(1L, rows(body, "RULE_IDENTITY_MISSING"));
        assertEquals(List.of("cp-a"), savedPolicies);
        assertEquals(2L, policyFlows(0));
    }

    @Test void aRuleFoundInTwoDifferentPoliciesIsAmbiguousAndNotAttributed() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-shared");
        policy("cp-b", "CP", "DOM-B", "PKG-B", "2026-11-01T00:00:00Z", "layer-2", List.of(), "uid-shared");
        var response = controller.uploadBound(request(false, MAPPING, HEADER + row("uid-shared", "", "", "x", 4)));
        assertEquals(200, response.getStatusCode().value(), "nothing was attributed, so nothing was stored");
        assertEquals(1L, rows(bodyOf(response), "AMBIGUOUS"));
        assertTrue(savedPolicies.isEmpty());
    }

    @Test void twoCollectionsOfOnePackageBindToTheNewestOne() {
        policy("cp-old", "CP", "DOM-A", "PKG-A", "2026-10-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        policy("cp-new", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "", "x", 4))));
        assertEquals(List.of("cp-new"), savedPolicies);
        assertEquals(1L, rows(body, "RESOLVED_NEWEST"));
        assertEquals(0L, rows(body, "RESOLVED"));
    }

    @Test void aRuleOnlyAnOlderCollectionStillHoldsIsNotAttributedToTheStaleCopy() {
        policy("cp-old", "CP", "DOM-A", "PKG-A", "2026-10-01T00:00:00Z", "layer-1", List.of(), "uid-gone");
        policy("cp-new", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING, HEADER + row("uid-gone", "", "", "x", 4))));
        assertEquals(1L, rows(body, "RULE_NOT_IN_ANY_SNAPSHOT"));
        assertTrue(savedPolicies.isEmpty());
    }

    @Test void twoCollectionsWithTheSameNewestTimeAreAmbiguous() {
        policy("cp-1", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        policy("cp-2", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "", "x", 4))));
        assertEquals(1L, rows(body, "AMBIGUOUS"));
        assertTrue(savedPolicies.isEmpty());
    }

    @Test void theLayerUuidNarrowsARuleThatTwoPoliciesHold() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-shared");
        policy("cp-b", "CP", "DOM-B", "PKG-B", "2026-11-01T00:00:00Z", "layer-2", List.of(), "uid-shared");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING_LAYER, HEADER + row("uid-shared", "layer-2", "", "x", 4))));
        assertEquals(List.of("cp-b"), savedPolicies);
        assertEquals(1L, rows(body, "RESOLVED"));
        // The same row without a layer cannot be told apart, and a layer that matches neither proves nothing.
        savedPolicies.clear();
        var none = bodyOf(controller.uploadBound(request(false, MAPPING_LAYER, HEADER + row("uid-shared", "layer-9", "", "x", 4))));
        assertEquals(1L, rows(none, "AMBIGUOUS"));
        assertTrue(savedPolicies.isEmpty());
    }

    @Test void withoutARuleColumnTheUploadIsRefusedAndTheOldRouteKeepsTheSelectedPolicy() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var response = controller.uploadBound(request(false, MAPPING_NO_RULE, HEADER + row("uid-a1", "", "", "x", 1)));
        assertEquals(400, response.getStatusCode().value());
        assertEquals(Map.of("error", "POLICY_REQUIRED: map the rule column, or choose the policy"), response.getBody());
        assertTrue(savedPolicies.isEmpty());
        var selected = controller.upload("cp-a", request(false, MAPPING_NO_RULE, HEADER + row("uid-a1", "", "", "x", 1)));
        assertEquals(201, selected.getStatusCode().value());
        assertEquals(List.of("cp-a"), savedPolicies);
    }

    @Test void aDeviceGroupsOwnRuleBindsByItsUuidAlone() {
        policy("pan-dg1", "PAN", "DG-ONE", "DG-ONE", "2026-11-01T00:00:00Z", null, List.of(new Target("device-1", "FW-TANGO-04", "", "IN_SYNC")), "uuid-own", "uuid-shared");
        policy("pan-dg2", "PAN", "DG-TWO", "DG-TWO", "2026-11-01T00:00:00Z", null, List.of(new Target("device-2", "FW-JULIET-06", "", "IN_SYNC")), "uuid-shared");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-own", "", "", "FW-BRAVO-02", 3))));
        assertEquals(List.of("pan-dg1"), savedPolicies);
        assertEquals(1L, rows(body, "RESOLVED"));
    }

    @Test void aSharedRuleInTwoDeviceGroupSnapshotsIsResolvedByTheFirewallSerial() {
        policy("pan-dg1", "PAN", "DG-ONE", "DG-ONE", "2026-11-01T00:00:00Z", null, List.of(new Target("device-1", "FW-TANGO-04", "", "IN_SYNC")), "uuid-shared");
        policy("pan-dg2", "PAN", "DG-TWO", "DG-TWO", "2026-11-01T00:00:00Z", null, List.of(new Target("device-2", "FW-JULIET-06", "", "IN_SYNC")), "uuid-shared");
        var body = bodyOf(controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-2", "FW-TANGO-04", 8))));
        assertEquals(List.of("pan-dg2"), savedPolicies, "the serial decides; the name column says dg1's firewall and is not read");
        assertEquals(1L, rows(body, "RESOLVED_BY_DEVICE"));
        assertEquals(8L, flows(body, "RESOLVED_BY_DEVICE"));
    }

    @Test void aSerialThatIsNotInTheInventoryLeavesASharedRuleAmbiguous() {
        policy("pan-dg1", "PAN", "DG-ONE", "DG-ONE", "2026-11-01T00:00:00Z", null, List.of(new Target("device-1", "FW-TANGO-04", "", "IN_SYNC")), "uuid-shared");
        policy("pan-dg2", "PAN", "DG-TWO", "DG-TWO", "2026-11-01T00:00:00Z", null, List.of(new Target("device-2", "FW-JULIET-06", "", "IN_SYNC")), "uuid-shared");
        var unknown = bodyOf(controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-UNKNOWN", "FW-TANGO-04", 8))));
        assertEquals(1L, rows(unknown, "AMBIGUOUS"));
        var missing = bodyOf(controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "", "FW-JULIET-06", 8))));
        assertEquals(1L, rows(missing, "AMBIGUOUS"));
        // A serial in the inventory that no candidate lists as a target is no answer either.
        when(devices.listPanSerials()).thenReturn(List.of(new DeviceRepository.PanSerial("SN-SYNTH-3", "device-3")));
        var other = bodyOf(new OfflineAnalysisController(policies, analyses, rbac, new PolicyBulkhead(), withInventory()).uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-3", "x", 8))));
        assertEquals(1L, rows(other, "AMBIGUOUS"));
        assertTrue(savedPolicies.isEmpty());
    }
    OfflineRuleBinder withInventory() { var fresh = new OfflineRuleBinder(policies); fresh.setDeviceRepository(devices); return fresh; }

    @Test void theSameFlowsGiveTheSameResultWhateverTheDeviceNameColumnSays() {
        policy("pan-dg1", "PAN", "DG-ONE", "DG-ONE", "2026-11-01T00:00:00Z", null, List.of(new Target("device-1", "FW-TANGO-04", "", "IN_SYNC")), "uuid-shared");
        policy("pan-dg2", "PAN", "DG-TWO", "DG-TWO", "2026-11-01T00:00:00Z", null, List.of(new Target("device-2", "FW-JULIET-06", "", "IN_SYNC")), "uuid-shared");
        controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-1", "FW-TANGO-04", 8)));
        controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-1", "FW-JULIET-06", 8)));
        controller.uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-1", "", 8)));
        assertEquals(List.of("pan-dg1", "pan-dg1", "pan-dg1"), savedPolicies);
    }

    @Test void aSerialRecordedForTwoDevicesProvesNeither() {
        policy("pan-dg1", "PAN", "DG-ONE", "DG-ONE", "2026-11-01T00:00:00Z", null, List.of(new Target("device-1", "FW-TANGO-04", "", "IN_SYNC")), "uuid-shared");
        policy("pan-dg2", "PAN", "DG-TWO", "DG-TWO", "2026-11-01T00:00:00Z", null, List.of(new Target("device-2", "FW-JULIET-06", "", "IN_SYNC")), "uuid-shared");
        when(devices.listPanSerials()).thenReturn(List.of(new DeviceRepository.PanSerial("SN-SYNTH-1", "device-1"), new DeviceRepository.PanSerial("SN-SYNTH-1", "device-2")));
        var body = bodyOf(new OfflineAnalysisController(policies, analyses, rbac, new PolicyBulkhead(), withInventory())
            .uploadBound(request(false, MAPPING_DEVICE, HEADER + row("uuid-shared", "", "SN-SYNTH-1", "x", 8))));
        assertEquals(1L, rows(body, "AMBIGUOUS"));
    }

    @Test void aMaskedViewerCannotUploadAndReadsAreNotWrites() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var refused = controller.uploadBound(request(true, MAPPING, HEADER + row("uid-a1", "", "", "x", 1)));
        assertEquals(403, refused.getStatusCode().value());
        assertEquals(Map.of("error", "ADMIN_REQUIRED"), refused.getBody());
        assertTrue(savedPolicies.isEmpty());
        verifyNoInteractions(devices);
    }

    @Test void theUploadIdOfAListingMustBeAUuid() {
        assertEquals(400, controller.listUpload("not-a-uuid").getStatusCode().value());
        when(analyses.listByUpload("00000000-0000-4000-8000-000000000000")).thenReturn(List.of(Map.of("id", "analysis-1")));
        assertEquals(200, controller.listUpload("00000000-0000-4000-8000-000000000000").getStatusCode().value());
    }

    @Test void theBindingKeepsNoIdentityValueInItsCounters() {
        policy("cp-a", "CP", "DOM-A", "PKG-A", "2026-11-01T00:00:00Z", "layer-1", List.of(), "uid-a1");
        var response = controller.uploadBound(request(false, MAPPING, HEADER + row("uid-a1", "", "SN-SYNTH-1", "FW-TANGO-04", 1) + row("uid-unknown-marker", "", "", "x", 1)));
        String text = bodyOf(response).toString() + savedResults;
        assertFalse(text.contains("uid-unknown-marker") || text.contains("SN-SYNTH-1"), "counters carry numbers, never the rule uuid or serial of a row");
        var captor = ArgumentCaptor.forClass(Map.class);
        verify(analyses).save(eq("cp-a"), eq("synthetic-actor"), eq("synthetic.csv"), captor.capture());
    }
}
