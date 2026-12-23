package com.securityexpert.nexus.ui2.service.advisorystore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryCore;
import com.securityexpert.nexus.ui2.service.advisory.CheckPointAdvisoryParser;
import com.securityexpert.nexus.ui2.service.advisory.DefaultAdvisoryCore;

/**
 * The confirm and reject action of a proposed Check Point fix rule (ADVISORY_MATCHING_CONTRACT.md A.9) from the stored
 * resolved-issues lines to the verdicts and counts, with the real core and parser, the ingest service, an in-memory store, the
 * read service and the decision service. Every document, device, take and number is synthetic.
 */
class FixRuleDecisionTest {

    private static final Instant NOW = Instant.parse("2026-11-13T12:00:00Z");
    private static final String GATEWAY = "checkpoint:gaia-gateway";
    private static final String MANAGEMENT = "checkpoint:gaia-management";
    private static final String PAGE_R8120 = "https://sc1.checkpoint.com/documents/Jumbo_HFA/R81.20/Jumbo/Jumbo_Maintrain/R81.20/All_Resolved_Issues.html";
    private static final String PAGE_R82 = "https://sc1.checkpoint.com/documents/Jumbo_HFA/R82/Jumbo/Jumbo_Maintrain/R82/All_Resolved_Issues.html";
    private static final String RECORDS = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/90xxx/";
    private static final String THIRD = "checkpoint:CVE-2026-90002";
    private static final String ACTOR = "a1b2c3d4e5f6";

    private final AdvisoryCore core = new DefaultAdvisoryCore(List.of(new CheckPointAdvisoryParser()));
    private final AdvisoryTestSupport.MemoryRepository repo = new AdvisoryTestSupport.MemoryRepository();
    private final AdvisoryIngestService ingest = new AdvisoryIngestService(repo, () -> Optional.of(core));
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final AdvisoryFixRuleService decisions = new AdvisoryFixRuleService(repo, () -> Optional.of(core));
    private Map<String, String> hotfix;

    private static String row(String product, String description) {
        return "<tr class=\"- topic/row\"><td><p>PRJ-1</p></td><td><p>" + product + "</p></td><td><p>" + description + "</p></td></tr>";
    }

    private static byte[] page(int take, String... rows) {
        return ("<section class=\"- topic/section section\" id=\"All_Resolved_Issues__Take_" + take + "\"><h2>Take " + take
                + "</h2><table><tbody>" + String.join("", rows) + "</tbody></table></section>").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] pages(byte[]... parts) {
        StringBuilder all = new StringBuilder();
        for (byte[] p : parts) all.append(new String(p, StandardCharsets.UTF_8));
        return all.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] record(String cve, String assigner) {
        return ("{\"cveMetadata\":{\"cveId\":\"" + cve + "\",\"assignerShortName\":\"" + assigner + "\",\"state\":\"PUBLISHED\","
                + "\"datePublished\":\"2026-10-01T00:00:00Z\"},\"containers\":{\"cna\":{\"title\":\"Synthetic " + cve + "\",\"affected\":[],"
                + "\"metrics\":[{\"cvssV3_1\":{\"baseScore\":8.1,\"baseSeverity\":\"HIGH\"}}],\"references\":[{\"url\":"
                + "\"https://support.checkpoint.com/results/sk/sk9100002\"}]}}}").getBytes(StandardCharsets.UTF_8);
    }

    private static DeviceSummaryRecord device(String id, String role, String name, String version) {
        return new DeviceSummaryRecord(id, role, "check_point", DeviceEnrollmentState.ENROLLED, Optional.of(name),
                Optional.of("Example Appliance"), Optional.ofNullable(version), Optional.empty(), Optional.empty());
    }

    /** One third-party CVE resolved in R81.20 take 166 and in R82 take 126, plus one named in two R81.20 takes. */
    @BeforeEach
    void load() {
        String run = "run-checkpoint-0001";
        ingest.ingest("checkpoint", run, PAGE_R8120, pages(
                page(166, row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90002."),
                        row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90004.")),
                page(170, row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90004."))));
        ingest.ingest("checkpoint", run, PAGE_R82, page(126, row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90002.")));
        ingest.ingest("checkpoint", run, RECORDS + "CVE-2026-90002.json", record("CVE-2026-90002", "someoneelse"));
        ingest.ingest("checkpoint", run, RECORDS + "CVE-2026-90004.json", record("CVE-2026-90004", "someoneelse"));
        ingest.complete("checkpoint", run, "{\"documents_fetched\":4,\"documents_failed\":0}".getBytes(StandardCharsets.UTF_8));
        when(devices.listAll()).thenReturn(List.of(
                device("gw-165", "gateway", "FW-TANGO-01", "R81.20"),
                device("gw-166", "gateway", "FW-TANGO-02", "R81.20"),
                device("gw-167", "gateway", "FW-TANGO-03", "R81.20"),
                device("mds-120", "management_server", "FW-TANGO-04", "R81.20"),
                device("gw-r82", "gateway", "FW-TANGO-05", "R82")));
        hotfix = Map.of("gw-165", "R81.20 Jumbo Take 165", "gw-166", "R81.20 Jumbo Take 166", "gw-167", "R81.20 Jumbo Take 167",
                "mds-120", "R81.20 Jumbo Take 120", "gw-r82", "R82 Jumbo Take 120");
    }

    private AdvisoryReadService read() {
        return new AdvisoryReadService(repo, devices, () -> Optional.of(core), () -> hotfix, Map::of);
    }

    private Map<String, Map<String, Object>> fleet() {
        var facts = devices.listAll().stream().map(d -> AdvisoryReadService.facts(d, hotfix.get(d.deviceId()))).toList();
        return read().vulnerabilities(facts, NOW);
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> fixRules(String advisoryId) {
        return (List<Map<String, Object>>) read().detail(advisoryId, NOW).orElseThrow().get("fix_rules");
    }

    private Map<String, Object> rule(String advisoryId, String product, String train) {
        return fixRules(advisoryId).stream().filter(r -> r.get("product_key").equals(product) && r.get("train").equals(train))
                .findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> verdict(String advisoryId, String deviceId) {
        return ((List<Map<String, Object>>) read().detail(advisoryId, NOW).orElseThrow().get("devices")).stream()
                .filter(d -> d.get("device_id").equals(deviceId)).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> counts(String advisoryId) {
        return (Map<String, Object>) ((Map<String, Object>) read().detail(advisoryId, NOW).orElseThrow().get("advisory")).get("devices");
    }

    private AdvisoryFixRuleService.Answer decide(String advisoryId, Map<String, Object> proposal, String decision) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("product_key", proposal.get("product_key"));
        body.put("train", proposal.get("train"));
        body.put("take", proposal.get("take"));
        body.put("line_sha256", proposal.get("line_sha256"));
        body.put("decision", decision);
        return decisions.decide(ACTOR, advisoryId, body);
    }

    @Test
    void aProposalShowsItsTakeItsPublicVendorLineAndItsHashAndIsPending() {
        List<Map<String, Object>> rules = fixRules(THIRD);
        assertEquals(List.of(GATEWAY + "|R81.20", MANAGEMENT + "|R81.20", GATEWAY + "|R82", MANAGEMENT + "|R82").stream().sorted().toList(),
                rules.stream().map(r -> r.get("product_key") + "|" + r.get("train")).sorted().toList());
        Map<String, Object> gateway = rule(THIRD, GATEWAY, "R81.20");
        assertEquals(166, gateway.get("take"));
        assertEquals("R81.20 Jumbo Take 166", gateway.get("proposed_take"));
        assertEquals("UPDATE: A component was updated to fix CVE-2026-90002.", gateway.get("line"));
        assertTrue(((String) gateway.get("line_sha256")).matches("[0-9a-f]{64}"));
        assertEquals("PENDING", gateway.get("state"));
        assertEquals(true, gateway.get("decidable"));
        assertNull(gateway.get("decided_by"));
        assertEquals(THIRD, gateway.get("advisory_id"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aPendingProposalIsNeverAffectedAndIsOnlyInItsOwnCount() {
        Map<String, Object> v = fleet().get("gw-165");
        assertEquals(0, v.get("affected"));
        assertEquals(2, v.get("pending"), "CVE-2026-90002 (one proposed take) and CVE-2026-90004 (two takes) both wait");
        Map<String, Object> verdict = verdict(THIRD, "gw-165");
        assertEquals("NOT_EVALUABLE", verdict.get("verdict"));
        assertEquals("FIX_RULE_UNCONFIRMED", verdict.get("basis"));
        assertEquals(0, counts(THIRD).get("affected"));
        assertEquals(0, counts(THIRD).get("not_evaluable"));
    }

    @Test
    void confirmingMakesTheBoundaryExactlyTheTake() {
        assertEquals(200, decide(THIRD, rule(THIRD, GATEWAY, "R81.20"), "CONFIRMED").status());
        assertEquals("AFFECTED", verdict(THIRD, "gw-165").get("verdict"), "take - 1");
        assertEquals("CONFIRMED_FIX_RULE", verdict(THIRD, "gw-165").get("basis"));
        assertEquals("FIXED", verdict(THIRD, "gw-166").get("verdict"), "the take itself");
        assertEquals("FIXED", verdict(THIRD, "gw-167").get("verdict"), "take + 1");
        Map<String, Object> decided = rule(THIRD, GATEWAY, "R81.20");
        assertEquals("CONFIRMED", decided.get("state"));
        assertEquals(ACTOR, decided.get("decided_by"));
        assertTrue(decided.get("decided_at") instanceof String);
        // the management product and the other train are separate proposals and stay pending
        assertEquals("PENDING", rule(THIRD, MANAGEMENT, "R81.20").get("state"));
        assertEquals("PENDING", rule(THIRD, GATEWAY, "R82").get("state"));
        assertEquals("NOT_EVALUABLE", verdict(THIRD, "mds-120").get("verdict"));
        assertEquals("FIX_RULE_UNCONFIRMED", verdict(THIRD, "mds-120").get("basis"));
        assertEquals("NOT_EVALUABLE", verdict(THIRD, "gw-r82").get("verdict"));
    }

    @Test
    void theCountsAddUpAndAgreeBetweenTheAdvisoryAndTheDevice() {
        decide(THIRD, rule(THIRD, GATEWAY, "R81.20"), "CONFIRMED");
        Map<String, Object> advisory = counts(THIRD);
        // gateways on R81.20: 165 affected, 166 and 167 fixed; the management server and the R82 gateway are still pending
        assertEquals(1, advisory.get("affected"));
        assertEquals(2, advisory.get("fixed"));
        assertEquals(2, advisory.get("pending"));
        assertEquals(0, advisory.get("not_evaluable"));
        assertEquals(1, fleet().get("gw-165").get("affected"));
        assertEquals(1, fleet().get("gw-166").get("fixed"));
        assertEquals(2, fleet().get("mds-120").get("pending"), "its own proposal of CVE-2026-90002 and the two-take CVE-2026-90004");
        assertEquals(1, fleet().get("gw-165").get("pending"), "only the two-take CVE-2026-90004 is left pending");
        assertEquals("HIGH", fleet().get("gw-165").get("worst_severity"));
    }

    @Test
    void rejectingLeavesTheVerdictNotEvaluableAndOutOfThePendingCount() {
        assertEquals(200, decide(THIRD, rule(THIRD, GATEWAY, "R81.20"), "REJECTED").status());
        for (String id : List.of("gw-165", "gw-166", "gw-167")) {
            assertEquals("NOT_EVALUABLE", verdict(THIRD, id).get("verdict"), id);
            assertEquals("FIX_RULE_REJECTED", verdict(THIRD, id).get("basis"), id);
        }
        Map<String, Object> advisory = counts(THIRD);
        assertEquals(0, advisory.get("affected"));
        assertEquals(0, advisory.get("fixed"));
        assertEquals(3, advisory.get("not_evaluable"));
        assertEquals(2, advisory.get("pending"));
        assertEquals(0, fleet().get("gw-165").get("affected"));
        assertEquals("REJECTED", rule(THIRD, GATEWAY, "R81.20").get("state"));
    }

    @Test
    void theLatestDecisionWinsAndTheOldOneStaysAsHistory() {
        Map<String, Object> proposal = rule(THIRD, GATEWAY, "R81.20");
        decide(THIRD, proposal, "CONFIRMED");
        decide(THIRD, proposal, "REJECTED");
        assertEquals("REJECTED", rule(THIRD, GATEWAY, "R81.20").get("state"));
        decide(THIRD, proposal, "CONFIRMED");
        assertEquals("CONFIRMED", rule(THIRD, GATEWAY, "R81.20").get("state"));
        assertEquals(3, repo.decisions.size());
    }

    @Test
    void aChangedLineMakesTheProposalPendingAgainAndTheOldHashIsRefused() {
        Map<String, Object> before = rule(THIRD, GATEWAY, "R81.20");
        assertEquals(200, decide(THIRD, before, "CONFIRMED").status());
        // the vendor page is read again with the same takes and another wording of the line for take 166
        ingest.ingest("checkpoint", "run-checkpoint-0002", PAGE_R8120, pages(
                page(166, row("Gaia OS", "UPDATE: A bundled component was updated to fix CVE-2026-90002."),
                        row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90004.")),
                page(170, row("Gaia OS", "UPDATE: A component was updated to fix CVE-2026-90004."))));
        Map<String, Object> after = rule(THIRD, GATEWAY, "R81.20");
        assertEquals("PENDING", after.get("state"));
        assertFalse(before.get("line_sha256").equals(after.get("line_sha256")));
        assertEquals("NOT_EVALUABLE", verdict(THIRD, "gw-165").get("verdict"));
        assertEquals("FIX_RULE_UNCONFIRMED", verdict(THIRD, "gw-165").get("basis"));
        var refused = decide(THIRD, before, "CONFIRMED");
        assertEquals(409, refused.status());
        assertEquals("FIX_RULE_STALE", refused.body().get("code"));
        assertEquals(1, repo.decisions.size(), "the refused decision is not stored; the first one stays as history");
        // deciding on the new line works and is bound to it
        assertEquals(200, decide(THIRD, after, "CONFIRMED").status());
        assertEquals("CONFIRMED", rule(THIRD, GATEWAY, "R81.20").get("state"));
    }

    @Test
    void aWrongTakeOrAnUnknownLineIsStaleAndNothingIsStored() {
        Map<String, Object> proposal = new LinkedHashMap<>(rule(THIRD, GATEWAY, "R81.20"));
        Map<String, Object> wrongTake = new LinkedHashMap<>(proposal);
        wrongTake.put("take", 165);
        assertEquals(409, decide(THIRD, wrongTake, "CONFIRMED").status());
        Map<String, Object> wrongHash = new LinkedHashMap<>(proposal);
        wrongHash.put("line_sha256", "0".repeat(64));
        var refused = decide(THIRD, wrongHash, "CONFIRMED");
        assertEquals(409, refused.status());
        assertEquals("FIX_RULE_STALE", refused.body().get("code"));
        assertFalse(refused.body().toString().contains("0".repeat(64)), "no echo of the input");
        assertTrue(repo.decisions.isEmpty());
    }

    @Test
    void severalTakesAreNotConfirmableHereAndStayPending() {
        String multiple = "checkpoint:CVE-2026-90004";
        assertTrue(fixRules(multiple).isEmpty(), "no single take is proposed");
        assertEquals("MULTIPLE_FIX_TAKES", verdict(multiple, "gw-165").get("basis"));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("product_key", GATEWAY);
        body.put("train", "R81.20");
        body.put("take", 170);
        body.put("line_sha256", "d".repeat(64));
        body.put("decision", "CONFIRMED");
        var refused = decisions.decide(ACTOR, multiple, body);
        assertEquals(409, refused.status());
        assertEquals("FIX_RULE_NOT_CONFIRMABLE", refused.body().get("code"));
        assertEquals(0, counts(multiple).get("affected"));
        assertTrue(repo.decisions.isEmpty());
    }

    @Test
    void unknownAdvisoryProductAndTrainAreNotFound() {
        Map<String, Object> proposal = rule(THIRD, GATEWAY, "R81.20");
        assertEquals(404, decisions.decide(ACTOR, "checkpoint:CVE-2026-99999", body(proposal, GATEWAY, "R81.20", "CONFIRMED")).status());
        assertEquals("ADVISORY_NOT_FOUND", decisions.decide(ACTOR, "paloalto:CVE-2026-0001", body(proposal, GATEWAY, "R81.20", "CONFIRMED")).body().get("code"));
        assertEquals(404, decisions.decide(ACTOR, THIRD, body(proposal, "checkpoint:other", "R81.20", "CONFIRMED")).status());
        var noTrain = decisions.decide(ACTOR, THIRD, body(proposal, GATEWAY, "R82.20", "CONFIRMED"));
        assertEquals(404, noTrain.status());
        assertEquals("FIX_RULE_NOT_FOUND", noTrain.body().get("code"));
        assertTrue(repo.decisions.isEmpty());
    }

    private static Map<String, Object> body(Map<String, Object> proposal, String product, String train, String decision) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("product_key", product);
        body.put("train", train);
        body.put("take", proposal.get("take"));
        body.put("line_sha256", proposal.get("line_sha256"));
        body.put("decision", decision);
        return body;
    }

    @Test
    void aMalformedBodyIsRefusedWithAClosedCode() {
        Map<String, Object> proposal = rule(THIRD, GATEWAY, "R81.20");
        for (Map<String, Object> bad : List.of(
                body(proposal, GATEWAY, "R81.20", "APPROVED"),
                body(proposal, GATEWAY, "R81.20", "confirmed"),
                withNote(body(proposal, GATEWAY, "R81.20", "CONFIRMED"), "x".repeat(501)),
                withTake(body(proposal, GATEWAY, "R81.20", "CONFIRMED"), 1.5),
                withTake(body(proposal, GATEWAY, "R81.20", "CONFIRMED"), 0),
                withHash(body(proposal, GATEWAY, "R81.20", "CONFIRMED"), "ABC"),
                Map.<String, Object>of())) {
            var refused = decisions.decide(ACTOR, THIRD, bad);
            assertEquals(400, refused.status(), bad.toString());
            assertEquals("FIX_RULE_DECISION_INVALID", refused.body().get("code"));
        }
        assertEquals(400, decisions.decide(ACTOR, THIRD, null).status());
        assertEquals(403, decisions.decide(null, THIRD, body(proposal, GATEWAY, "R81.20", "CONFIRMED")).status());
        assertTrue(repo.decisions.isEmpty());
    }

    private static Map<String, Object> withNote(Map<String, Object> body, String note) { body.put("note", note); return body; }
    private static Map<String, Object> withTake(Map<String, Object> body, Number take) { body.put("take", take); return body; }
    private static Map<String, Object> withHash(Map<String, Object> body, String hash) { body.put("line_sha256", hash); return body; }

    @Test
    void theNoteIsStoredBoundedAndTheActorIsTheCaller() {
        Map<String, Object> proposal = rule(THIRD, GATEWAY, "R81.20");
        var ok = decisions.decide(ACTOR, THIRD, withNote(body(proposal, GATEWAY, "R81.20", "CONFIRMED"), "  Checked against the vendor line  "));
        assertEquals(200, ok.status());
        var stored = repo.decisions.getFirst();
        assertEquals("Checked against the vendor line", stored.note());
        assertEquals(ACTOR, stored.actor());
        assertEquals("CONFIRMED", stored.decision());
        assertEquals(THIRD, stored.advisoryId());
        assertEquals(Map.of("advisory_id", THIRD, "product_key", GATEWAY, "train", "R81.20", "take", 166, "state", "CONFIRMED"), ok.body());
    }

    @Test
    void aDecisionNeverTouchesAnotherSourceOrAnotherAdvisory() {
        decide(THIRD, rule(THIRD, GATEWAY, "R81.20"), "CONFIRMED");
        assertEquals("MULTIPLE_FIX_TAKES", verdict("checkpoint:CVE-2026-90004", "gw-165").get("basis"));
    }
}
