package com.securityexpert.nexus.ui2.service.advisorystore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryCore;
import com.securityexpert.nexus.ui2.service.advisory.CheckPointAdvisoryParser;
import com.securityexpert.nexus.ui2.service.advisory.DefaultAdvisoryCore;
import com.securityexpert.nexus.ui2.service.lifecycle.AdvisoryController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The decision route of a proposed Check Point fix rule through MockMvc (contract A.9): the controller's own defences (no actor,
 * the replay viewer), the closed codes and statuses, and the access flag of the detail. The role check itself is the action
 * registry's and is pinned by the route authorization golden table and {@code AdvisorySecurityTest}.
 */
class AdvisoryFixRuleControllerTest {

    private static final String ID = "checkpoint:CVE-2026-90002";
    private static final String ROUTE = "/api/v2/lifecycle/advisories/" + ID + "/fix-rule-decision";
    private static final ObjectMapper JSON = new ObjectMapper();

    private final AdvisoryCore core = new DefaultAdvisoryCore(List.of(new CheckPointAdvisoryParser()));
    private final AdvisoryTestSupport.MemoryRepository repo = new AdvisoryTestSupport.MemoryRepository();
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final RbacEvaluator rbac = mock(RbacEvaluator.class);
    private MockMvc mvc;
    private AdvisoryReadService read;

    @BeforeEach
    void setUp() {
        var ingest = new AdvisoryIngestService(repo, () -> Optional.of(core));
        String page = "<section class=\"- topic/section section\" id=\"All_Resolved_Issues__Take_166\"><h2>Take 166</h2><table><tbody>"
                + "<tr class=\"- topic/row\"><td><p>PRJ-1</p></td><td><p>Gaia OS</p></td><td><p>UPDATE: A component was updated to fix CVE-2026-90002.</p></td></tr>"
                + "</tbody></table></section>";
        ingest.ingest("checkpoint", "run-1", "https://sc1.checkpoint.com/documents/Jumbo_HFA/R81.20/Jumbo/Jumbo_Maintrain/R81.20/All_Resolved_Issues.html", page.getBytes(StandardCharsets.UTF_8));
        ingest.ingest("checkpoint", "run-1", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/90xxx/CVE-2026-90002.json",
                ("{\"cveMetadata\":{\"cveId\":\"CVE-2026-90002\",\"assignerShortName\":\"someoneelse\",\"state\":\"PUBLISHED\",\"datePublished\":\"2026-10-01T00:00:00Z\"},"
                        + "\"containers\":{\"cna\":{\"title\":\"Synthetic\",\"affected\":[],\"references\":[]}}}").getBytes(StandardCharsets.UTF_8));
        ingest.complete("checkpoint", "run-1", "{\"documents_fetched\":2,\"documents_failed\":0}".getBytes(StandardCharsets.UTF_8));
        when(devices.listAll()).thenReturn(List.of(new DeviceSummaryRecord("gw-1", "gateway", "check_point", DeviceEnrollmentState.ENROLLED,
                Optional.of("FW-TANGO-01"), Optional.of("Example Appliance"), Optional.of("R81.20"), Optional.empty(), Optional.empty())));
        read = new AdvisoryReadService(repo, devices, () -> Optional.of(core), () -> Map.of("gw-1", "R81.20 Jumbo Take 119"), Map::of);
        byte[] key = String.join("-", "synthetic", "fix", "rule", "key").getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenReturn(
                new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty()));
        var controller = new AdvisoryController(read, new AdvisoryFixRuleService(repo, () -> Optional.of(core)), rbac);
        mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(advice).build();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> proposal() {
        return ((List<Map<String, Object>>) read.detail(ID, Instant.now()).orElseThrow().get("fix_rules")).stream()
                .filter(r -> r.get("product_key").equals("checkpoint:gaia-gateway")).findFirst().orElseThrow();
    }

    private String body(Map<String, Object> proposal, String decision) throws Exception {
        return JSON.writeValueAsString(Map.of("product_key", proposal.get("product_key"), "train", proposal.get("train"),
                "take", proposal.get("take"), "line_sha256", proposal.get("line_sha256"), "decision", decision));
    }

    @Test
    void aSecurityAdminSessionDecidesAndTheAnswerIsClosed() throws Exception {
        Map<String, Object> p = proposal();
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .contentType(MediaType.APPLICATION_JSON).content(body(p, "CONFIRMED")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.state").value("CONFIRMED")).andExpect(jsonPath("$.take").value(166));
        assertEquals("CONFIRMED", proposal().get("state"));
        assertEquals("a1b2c3d4e5f6", repo.decisions.getFirst().actor());
    }

    @Test
    void theReplayViewerAndAnUnidentifiedCallerAreRefusedBeforeAnythingIsStored() throws Exception {
        Map<String, Object> p = proposal();
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true)
                        .contentType(MediaType.APPLICATION_JSON).content(body(p, "CONFIRMED")))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FIX_RULE_DECISION_NOT_PERMITTED"));
        mvc.perform(post(ROUTE).contentType(MediaType.APPLICATION_JSON).content(body(p, "CONFIRMED")))
                .andExpect(status().isForbidden());
        assertTrue(repo.decisions.isEmpty());
    }

    @Test
    void aStaleLineIs409AnUnknownAdvisoryIs404AndABadBodyIs400() throws Exception {
        Map<String, Object> p = proposal();
        String stale = JSON.writeValueAsString(Map.of("product_key", p.get("product_key"), "train", p.get("train"), "take", p.get("take"),
                "line_sha256", "e".repeat(64), "decision", "CONFIRMED"));
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .contentType(MediaType.APPLICATION_JSON).content(stale))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("FIX_RULE_STALE"));
        mvc.perform(post("/api/v2/lifecycle/advisories/checkpoint:CVE-2026-99999/fix-rule-decision")
                        .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .contentType(MediaType.APPLICATION_JSON).content(body(p, "CONFIRMED")))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("ADVISORY_NOT_FOUND"));
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"decision\":\"MAYBE\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("FIX_RULE_DECISION_INVALID"));
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6"))
                .andExpect(status().isBadRequest());
        assertTrue(repo.decisions.isEmpty());
    }

    @Test
    void theDetailTellsWhetherThisSessionMayDecide() throws Exception {
        String url = "/api/v2/lifecycle/advisories/" + ID;
        mvc.perform(get(url).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.can_decide_fix_rules").value(true));
        mvc.perform(get(url).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                        .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true))
                .andExpect(status().isOk()).andExpect(jsonPath("$.can_decide_fix_rules").value(false));
        mvc.perform(get(url)).andExpect(status().isOk()).andExpect(jsonPath("$.can_decide_fix_rules").value(false));
        when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenReturn(
                new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty()));
        mvc.perform(get(url).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.can_decide_fix_rules").value(false));
    }

    @Test
    void theMaskedPersonaSeesTheVersionTheVendorLineAndTheHashUnchangedAndAMaskedActor() throws Exception {
        Map<String, Object> p = proposal();
        mvc.perform(post(ROUTE).requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "a1b2c3d4e5f6")
                .contentType(MediaType.APPLICATION_JSON).content(body(p, "CONFIRMED"))).andExpect(status().isOk());
        String masked = mvc.perform(get("/api/v2/lifecycle/advisories/" + ID).requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(masked.contains("\"proposed_take\":\"R81.20 Jumbo Take 166\""), masked);
        assertTrue(masked.contains("UPDATE: A component was updated to fix CVE-2026-90002."), masked);
        assertTrue(masked.contains((String) p.get("line_sha256")), masked);
        assertFalse(masked.contains("a1b2c3d4e5f6"), "the deciding actor is a pseudonym for the masked persona: " + masked);
        assertTrue(masked.contains("\"decided_by\":\""), masked);
    }
}
