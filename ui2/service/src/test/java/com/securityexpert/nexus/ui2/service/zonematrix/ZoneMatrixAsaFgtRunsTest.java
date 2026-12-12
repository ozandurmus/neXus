package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.policy.HaPolicyPairing;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunServiceTest.DirectExecutor;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunServiceTest.FakeRuns;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Reason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Verdict;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Zone matrix delivery step AFD-3 (docs/design/ZONE_MATRIX_CONTRACT.md Amendment 2026-11-30, A.1 Q2 / Q3 / Q4 / Q5, A.4,
 * A.5 step 3, A.6 rows AF-6, AF-7, AF-8, AF-16, AF-17, AF-19, AF-21): Cisco ASA and FortiGate policies are evaluated by
 * durable runs, counted in the headline once per ACE and once per same-content HA pair, and listed as evaluated.
 *
 * <p>The policies are real configuration text mapped by the production mappers; names are synthetic
 * ({@code FW-TANGO-04}) and addresses come from the RFC 5737 documentation blocks only.</p>
 */
class ZoneMatrixAsaFgtRunsTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant T0 = Instant.parse("2026-11-30T08:00:00Z");

    private final List<ZoneMatrixRunService> services = new ArrayList<>();

    @AfterEach void closeAll() { services.forEach(ZoneMatrixRunService::close); }

    // ------------------------------------------------------------------ fixture

    private static final class MutableClock extends Clock {
        private Instant instant;
        MutableClock(Instant initial) { this.instant = initial; }
        void set(Instant next) { this.instant = next; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return instant; }
    }

    private static final class MutableCatalog implements PolicyCatalog {
        final List<Map<String, Object>> views = new ArrayList<>();
        final Map<String, PolicySnapshot> snapshots = new ConcurrentHashMap<>();

        void put(PolicySnapshot s) {
            snapshots.put(s.metadata().id(), s);
            views.removeIf(v -> s.metadata().id().equals(v.get("id")));
            views.add(view(s, s.metadata().collectedAt()));
        }

        /** A catalog row whose time text is replaced (an artefact time that cannot be read). */
        void putWithTime(PolicySnapshot s, String collectedAt) {
            snapshots.put(s.metadata().id(), s);
            views.removeIf(v -> s.metadata().id().equals(v.get("id")));
            views.add(view(s, collectedAt));
        }

        private static Map<String, Object> view(PolicySnapshot s, String collectedAt) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.metadata().id());
            m.put("name", s.metadata().name());
            m.put("vendor", s.metadata().vendor());
            m.put("sourceId", s.metadata().sourceId());
            m.put("sourceName", s.metadata().sourceName());
            m.put("containerId", s.metadata().containerId());
            m.put("containerName", s.metadata().containerName());
            m.put("collectedAt", collectedAt);
            m.put("ruleCount", s.ruleCount());
            m.put("targets", List.of());
            return m;
        }

        @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(views); }

        @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.ofNullable(snapshots.get(policyId)); }
    }

    private final class Env {
        final MutableClock clock = new MutableClock(T0);
        final ZoneMatrixServiceTest.Memory versions = new ZoneMatrixServiceTest.Memory();
        final MutableCatalog catalog = new MutableCatalog();
        final FakeRuns runs = new FakeRuns();
        final ZoneMatrixRunService runService;
        final ZoneMatrixService matrixService;

        Env() {
            this.runService = new ZoneMatrixRunService(runs, versions, catalog, MAPPER, clock, Duration.ofMinutes(5),
                    ZoneMatrixStaleness.INTERIM_PO_2026_11_23, new DirectExecutor(), ZoneMatrixRunService.newWatchdog());
            services.add(runService);
            this.matrixService = new ZoneMatrixService(versions, new ZoneMatrixService.Principals() {
                @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
                @Override public boolean isRoot(String actor) { return false; }
            }, MAPPER, clock, catalog, null, null, null, runService::submitPublishedVersion);
        }

        /** Publishes v1: user 192.0.2.0/25 and database 203.0.113.0/24, default DENY_ALL (every cell denied). */
        String publish() {
            matrixService.createZone("security-1", null,
                    new ZoneMatrixService.ZoneInput("Z-USER", "", "USER", List.of("192.0.2.0/25")));
            long rev = versions.draft().orElseThrow().revision();
            matrixService.createZone("security-1", rev,
                    new ZoneMatrixService.ZoneInput("Z-DB", "", "DATABASE", List.of("203.0.113.0/24")));
            var draft = versions.draft().orElseThrow();
            return (String) matrixService.publish("compliance-1", false,
                    new ZoneMatrixService.PublishRequest(draft.revision(), draft.contentSha256(), null)).get("version_id");
        }

        /** The unresolved findings of each policy's latest COMPLETE run (earlier runs keep their own rows). */
        List<ZoneMatrixRunRepository.Finding> openFindings() {
            List<ZoneMatrixRunRepository.Finding> out = new ArrayList<>();
            runs.rows.values().stream().map(r -> r.policy).distinct().forEach(policy ->
                    runs.latestComplete(policy).ifPresent(run -> runs.findingsOf(run.runId()).stream()
                            .filter(f -> f.resolvedAt() == null).forEach(out::add)));
            return out;
        }

        /** One resolved finding per rule uid (every run keeps its own row of a finding, and a resolution marks them all). */
        List<ZoneMatrixRunRepository.Finding> resolvedFindings() {
            Map<String, ZoneMatrixRunRepository.Finding> byUid = new LinkedHashMap<>();
            runs.storedRows.stream().map(r -> r.finding).filter(f -> f.resolvedAt() != null)
                    .forEach(f -> byUid.putIfAbsent(f.ruleUid(), f));
            return List.copyOf(byUid.values());
        }
    }

    private static final String ASA_INTERFACES = """
            ASA Version 9.18(4)22
            interface GigabitEthernet0/0
             nameif outside
             security-level 0
            interface GigabitEthernet0/1
             nameif inside
             security-level 100
            interface GigabitEthernet0/2
             nameif dmz
             security-level 50
            """;

    private static final String ACE_A = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432\n";
    private static final String ACE_B = "access-list ACL-IN extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5432\n";
    private static final String ACE_A_EDITED = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5433\n";

    private static PolicySnapshot asa(String deviceId, Instant collectedAt, String config) {
        return AsaPolicyMapper.map(deviceId, "FW-TANGO-04", collectedAt.toString(), "artefact-" + deviceId,
                AsaConfigPolicyParser.parse(config));
    }

    private static String asaConfig(String aces, String bindings) {
        return ASA_INTERFACES + aces + bindings;
    }

    private static final String BIND_INSIDE = "access-group ACL-IN in interface inside\n";
    /** Every interface has an inbound ACL, so the policy has no security-level coverage item and its coverage is COMPLETE. */
    private static final String BIND_ALL = BIND_INSIDE
            + "access-group ACL-IN in interface outside\naccess-group ACL-IN in interface dmz\n";

    private static List<ZoneMatrixRunRepository.Finding> violations(List<ZoneMatrixRunRepository.Finding> findings) {
        return findings.stream().filter(f -> "VIOLATION".equals(f.outcome())).toList();
    }

    // ------------------------------------------------------------------ AF-6 (Q4)

    @Test
    void af6_anAsaAclBoundToTwoInterfacesYieldsOneFindingAndOneHeadlineEntryPerAce() {
        var env = new Env();
        env.publish();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A + ACE_B,
                "access-group ACL-IN in interface inside\naccess-group ACL-IN in interface dmz\n")));
        assertEquals(1, env.runService.submitCompletedCollections().size());

        List<ZoneMatrixRunRepository.Finding> open = violations(env.openFindings());
        assertEquals(2, open.size(), "one finding per (ACL, ACE), not one per binding");
        assertEquals(2, open.stream().map(ZoneMatrixRunRepository.Finding::ruleUid).distinct().count());
        for (var f : open) {
            assertTrue(f.sectionName().contains("inside in") && f.sectionName().contains("dmz in"),
                    "the bindings are listed as context: " + f.sectionName());
        }
        StoredSummary summary = env.runService.storedSummary();
        assertEquals(2, summary.headline().distinctViolatingRules(), "the headline counts each ACE once");
        assertEquals(2, summary.findings().size());
    }

    // ------------------------------------------------------------------ AF-7 (Q3)

    @Test
    void af7_insertingOrMovingAnAceKeepsItsFirstObservedAtAndEditingItResolvesAsRuleChangedAndOpensANewFinding() {
        var env = new Env();
        env.publish();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_ALL)));
        env.runService.submitCompletedCollections();
        ZoneMatrixRunRepository.Finding first = violations(env.openFindings()).get(0);
        assertEquals(T0, first.firstObservedAt());

        // An ACE inserted above the violating one: the identity and firstObservedAt stay, the new ACE is a new finding.
        Instant t1 = T0.plus(Duration.ofHours(1));
        env.clock.set(t1);
        env.catalog.put(asa("dev-asa-01", t1, asaConfig(ACE_B + ACE_A, BIND_ALL)));
        env.runService.submitCompletedCollections();
        ZoneMatrixRunRepository.Finding kept = violations(env.openFindings()).stream()
                .filter(f -> f.ruleUid().equals(first.ruleUid())).findFirst().orElseThrow();
        assertEquals(T0, kept.firstObservedAt(), "inserting an ACE above does not reset firstObservedAt");
        assertEquals(t1, kept.lastObservedAt());
        ZoneMatrixRunRepository.Finding inserted = violations(env.openFindings()).stream()
                .filter(f -> !f.ruleUid().equals(first.ruleUid())).findFirst().orElseThrow();
        assertEquals(t1, inserted.firstObservedAt());
        assertTrue(env.resolvedFindings().isEmpty());

        // Moving it (order swapped): still the same identity and date.
        Instant t2 = T0.plus(Duration.ofHours(2));
        env.clock.set(t2);
        env.catalog.put(asa("dev-asa-01", t2, asaConfig(ACE_A + ACE_B, BIND_ALL)));
        env.runService.submitCompletedCollections();
        assertEquals(T0, violations(env.openFindings()).stream()
                .filter(f -> f.ruleUid().equals(first.ruleUid())).findFirst().orElseThrow().firstObservedAt());

        // Editing the ACE (the service changes): the old finding resolves as "rule changed", a new one opens.
        Instant t3 = T0.plus(Duration.ofHours(3));
        env.clock.set(t3);
        env.catalog.put(asa("dev-asa-01", t3, asaConfig(ACE_A_EDITED + ACE_B, BIND_ALL)));
        env.runService.submitCompletedCollections();
        var resolved = env.resolvedFindings();
        assertEquals(1, resolved.size());
        assertEquals(first.ruleUid(), resolved.get(0).ruleUid());
        assertEquals("RULE_CHANGED", resolved.get(0).resolutionReason());
        ZoneMatrixRunRepository.Finding replacement = violations(env.openFindings()).stream()
                .filter(f -> !f.ruleUid().equals(first.ruleUid()) && f.firstObservedAt().equals(t3)).findFirst().orElseThrow();
        assertNotEquals(first.ruleUid(), replacement.ruleUid());
    }

    @Test
    void af7_aRemovedAceWithNoNewViolatingAceResolvesAsRemovedOrDisabled() {
        var env = new Env();
        env.publish();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A + ACE_B, BIND_ALL)));
        env.runService.submitCompletedCollections();
        Instant t1 = T0.plus(Duration.ofHours(1));
        env.clock.set(t1);
        env.catalog.put(asa("dev-asa-01", t1, asaConfig(ACE_B, BIND_ALL)));
        env.runService.submitCompletedCollections();
        var resolved = env.resolvedFindings();
        assertEquals(1, resolved.size());
        assertEquals("RULE_REMOVED_OR_DISABLED", resolved.get(0).resolutionReason());
    }

    @Test
    void af7_aFortiGatePolicyKeepsItsPolicyIdAsAnOpaqueIdentityWhenAPolicyIsInsertedAbove() {
        var env = new Env();
        env.publish();
        env.catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("5", "USER-TO-DB", "HOST-USER-10")));
        env.runService.submitCompletedCollections();
        ZoneMatrixRunRepository.Finding first = violations(env.openFindings()).get(0);

        Instant t1 = T0.plus(Duration.ofHours(1));
        env.clock.set(t1);
        env.catalog.put(fgt("dev-fgt-01", t1,
                fgtPolicy("9", "OTHER", "HOST-USER-11") + fgtPolicy("5", "USER-TO-DB", "HOST-USER-10")));
        env.runService.submitCompletedCollections();
        ZoneMatrixRunRepository.Finding kept = violations(env.openFindings()).stream()
                .filter(f -> f.ruleUid().equals(first.ruleUid())).findFirst().orElseThrow();
        assertEquals(T0, kept.firstObservedAt(), "a FortiGate policy keeps its policy id across an insertion");
        assertTrue(env.resolvedFindings().isEmpty());
    }

    // ------------------------------------------------------------------ AF-8 (Q2)

    /** Two members with the same configuration text; the pairing source says {@code outcome} for them. */
    private Env pairedMembers(HaPolicyPairing.Outcome outcome, Instant memberBCollectedAt) {
        var env = new Env();
        env.publish();
        PolicySnapshot a = asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE));
        PolicySnapshot b = asa("dev-asa-02", memberBCollectedAt, asaConfig(ACE_A, BIND_INSIDE));
        env.catalog.put(a);
        env.catalog.put(b);
        if (outcome != null) {
            env.runService.setHaPairResults(() -> List.of(new HaPolicyPairing.Result("pair-1", "ASA",
                    a.metadata().containerName(), outcome,
                    outcome == HaPolicyPairing.Outcome.UNKNOWN ? HaPolicyPairing.Reason.PAIR_IDENTITY_NOT_MATCH : null,
                    "dev-asa-01", "dev-asa-02", T0.toString(), memberBCollectedAt.toString())));
        }
        assertEquals(2, env.runService.submitCompletedCollections().size());
        return env;
    }

    @Test
    void af8_aSamePairWithBothMembersCurrentCountsOnceThroughItsRepresentative() {
        var env = pairedMembers(HaPolicyPairing.Outcome.SAME, T0);
        StoredSummary summary = env.runService.storedSummary();
        assertEquals(1, summary.headline().distinctViolatingRules(), "a SAME pair counts once");
        assertEquals(2, summary.findings().size(), "both members' findings stay listed");
        StoredFinding memberA = finding(summary, "dev-asa-01");
        StoredFinding memberB = finding(summary, "dev-asa-02");
        assertEquals("SAME", memberA.haPairOutcome());
        assertEquals("SAME", memberB.haPairOutcome());
        assertFalse(memberA.sameContentAsPeer(), "member A is the deterministic representative");
        assertTrue(memberB.sameContentAsPeer(), "member B is shown as same content");

        // The same words reach the answer of the summary route (A.1 Q2): the representative is the counted member.
        Map<String, Object> jsonA = projected(summary, memberA);
        Map<String, Object> jsonB = projected(summary, memberB);
        assertEquals("SAME", jsonA.get("ha_pair_outcome"));
        assertEquals(false, jsonA.get("same_content_as_peer"));
        assertEquals("SAME", jsonB.get("ha_pair_outcome"));
        assertEquals(true, jsonB.get("same_content_as_peer"));
    }

    @Test
    void af8_aSamePairIsNotMergedWhileEitherMemberIsStale() {
        var env = pairedMembers(HaPolicyPairing.Outcome.SAME, T0.minus(Duration.ofHours(30)));
        StoredSummary summary = env.runService.storedSummary();
        assertEquals(2, summary.headline().distinctViolatingRules(), "a stale member breaks the 'both CURRENT' condition");
        assertTrue(summary.findings().stream().noneMatch(StoredFinding::sameContentAsPeer));
    }

    @Test
    void af8_divergentAndUnknownPairsCountEachMemberAndEveryFindingCarriesThePairOutcome() {
        for (HaPolicyPairing.Outcome outcome
                : List.of(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, HaPolicyPairing.Outcome.UNKNOWN)) {
            var env = pairedMembers(outcome, T0);
            StoredSummary summary = env.runService.storedSummary();
            assertEquals(2, summary.headline().distinctViolatingRules(), outcome.name());
            assertEquals(2, summary.findings().size());
            for (StoredFinding f : summary.findings()) {
                assertEquals(outcome.name(), f.haPairOutcome(), outcome.name());
                assertFalse(f.sameContentAsPeer(), outcome.name());
                Map<String, Object> json = projected(summary, f);
                assertEquals(outcome.name(), json.get("ha_pair_outcome"), outcome.name());
                assertEquals(false, json.get("same_content_as_peer"), outcome.name());
            }
        }
    }

    @Test
    void af8_withoutAPairingOutcomeNoPairIsMergedAndNoOutcomeIsInvented() {
        var env = pairedMembers(null, T0);
        StoredSummary summary = env.runService.storedSummary();
        assertEquals(2, summary.headline().distinctViolatingRules());
        assertTrue(summary.findings().stream().allMatch(f -> f.haPairOutcome() == null && !f.sameContentAsPeer()));
        for (StoredFinding f : summary.findings()) {
            Map<String, Object> json = projected(summary, f);
            assertTrue(json.containsKey("ha_pair_outcome"));
            assertNull(json.get("ha_pair_outcome"), "no pairing is null in the answer, never a guessed word");
            assertEquals(false, json.get("same_content_as_peer"));
        }

        env.runService.setHaPairResults(() -> { throw new IllegalStateException("pairing unavailable"); });
        assertEquals(2, env.runService.storedSummary().headline().distinctViolatingRules(),
                "a failing pairing source never merges a pair");
    }

    /** The stored finding as the summary route answers it (names as stored), found by its finding id. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> projected(StoredSummary summary, StoredFinding f) {
        ZoneMatrixSummaryView.Labels labels = new ZoneMatrixSummaryView.Labels() {
            @Override public boolean masked() { return false; }
            @Override public boolean policyNamesMasked() { return false; }
            @Override public String policyName(String raw) { return raw; }
            @Override public String sourceName(String raw, String sourceId) { return raw; }
            @Override public String containerName(String raw) { return raw; }
            @Override public String ruleName(String raw, Integer ruleNumber) { return raw; }
            @Override public String zoneName(String versionId, String zoneId) { return "UNKNOWN"; }
        };
        var body = ZoneMatrixSummaryView.project(summary, labels, ZoneMatrixSummaryView.Query.defaults());
        for (Map<String, Object> row : (List<Map<String, Object>>) body.get("findings")) {
            if (java.util.Objects.equals(row.get("policy_source_id"), f.finding().policySourceId())
                    && java.util.Objects.equals(row.get("rule_uid"), f.finding().ruleUid())) {
                return row;
            }
        }
        throw new AssertionError("the finding is not in the answer");
    }

    private static StoredFinding finding(StoredSummary summary, String deviceId) {
        return summary.findings().stream()
                .filter(f -> f.finding().policySourceId().contains(deviceId) || deviceOf(summary, f).equals(deviceId))
                .findFirst().orElseThrow();
    }

    private static String deviceOf(StoredSummary summary, StoredFinding f) {
        return summary.policies().stream().filter(p -> p.policyId().equals(f.finding().policySourceId()))
                .map(ZoneMatrixRunService.PolicyCoverage::sourceId).findFirst().orElse("");
    }

    // ------------------------------------------------------------------ AF-16 (Q5)

    @Test
    void af16_anAsaPolicyIsStaleOnItsArtefactTimeWithTheInterimThresholdAndNeverCountsAsResolved() {
        var env = new Env();
        env.publish();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE)));
        env.runService.submitCompletedCollections();

        env.clock.set(T0.plus(Duration.ofHours(25)));
        StoredSummary summary = env.runService.storedSummary();
        var policy = summary.policies().get(0);
        assertEquals(Verdict.STALE, policy.staleness().verdict());
        assertTrue(policy.staleness().reasons().contains(Reason.SNAPSHOT_OLDER_THAN_THRESHOLD));
        assertEquals(Duration.ofHours(25), policy.staleness().snapshotAge(), "the age is the artefact's age");
        assertEquals(Duration.ofHours(24), summary.stalenessThreshold().value());
        assertTrue(summary.stalenessThreshold().source().contains("interim"), "the 24-hour value is labelled interim");
        assertEquals(1, summary.findings().size(), "a stale policy keeps its finding");
        assertEquals(Verdict.STALE, summary.findings().get(0).policyStaleness());
        assertTrue(env.resolvedFindings().isEmpty(), "staleness never resolves a finding");
        assertFalse(summary.headline().exact(), "a stale policy never makes the count exact");

        // The same holds for FortiGate.
        var fgtEnv = new Env();
        fgtEnv.publish();
        fgtEnv.catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")));
        fgtEnv.runService.submitCompletedCollections();
        fgtEnv.clock.set(T0.plus(Duration.ofHours(25)));
        StoredSummary fgtSummary = fgtEnv.runService.storedSummary();
        assertEquals(Verdict.STALE, fgtSummary.policies().get(0).staleness().verdict());
        assertEquals(1, fgtSummary.findings().size());
    }

    // ------------------------------------------------------------------ AF-17 (A.4)

    @Test
    void af17_aRunStartsOncePerNewArtefactTimeAndNeverTwiceForTheSameOne() {
        var env = new Env();
        env.publish();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE)));
        env.catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")));
        assertEquals(2, env.runService.submitCompletedCollections().size());
        assertEquals(0, env.runService.submitCompletedCollections().size(), "the same artefact time starts no run");
        assertEquals(2, env.runs.rows.size());

        Instant t1 = T0.plus(Duration.ofHours(2));
        env.clock.set(t1);
        env.catalog.put(asa("dev-asa-01", t1, asaConfig(ACE_A, BIND_INSIDE)));
        assertEquals(1, env.runService.submitCompletedCollections().size(), "a new artefact starts one run");
        assertEquals(0, env.runService.submitCompletedCollections().size());
        assertEquals(3, env.runs.rows.size());
    }

    @Test
    void af17_aCatalogRowWithoutAReadableArtefactTimeStartsNoRunOnAnyTrigger() {
        var env = new Env();
        env.catalog.putWithTime(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE)), "not-a-timestamp");
        env.catalog.putWithTime(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")), null);
        env.publish();
        assertTrue(env.runs.rows.isEmpty(), "the publish trigger starts no ASA / FortiGate run without an artefact time");
        assertEquals(0, env.runService.submitCompletedCollections().size());
        assertTrue(env.runs.rows.isEmpty());
    }

    @Test
    void af17_theNewVersionPublishStartsARunForEachStoredAsaAndFortiGatePolicy() {
        var env = new Env();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE)));
        env.catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")));
        env.publish();
        assertEquals(2, env.runs.rows.size());
        assertEquals(2, env.runs.rows.values().stream().filter(r -> "COMPLETE".equals(r.state)).count());
    }

    // ------------------------------------------------------------------ AF-19

    @Test
    void af19_aStoredAsaOrFortiGatePolicyIsEvaluatedAndNoLongerInTheNotEvaluatedList() {
        var env = new Env();
        env.catalog.put(asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE)));
        env.catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")));
        env.catalog.views.add(otherVendorRow());
        env.publish();

        StoredSummary summary = env.runService.storedSummary();
        assertEquals(List.of("ASA", "FGT"), summary.policies().stream().map(ZoneMatrixRunService.PolicyCoverage::vendor).toList());
        assertEquals(1, summary.notEvaluated().size());
        assertEquals("X", summary.notEvaluated().get(0).vendor());
        assertEquals(ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON, summary.notEvaluated().get(0).reason());
        assertTrue(summary.notEvaluated().stream().noneMatch(
                n -> ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON.equals(n.reason())));
        assertEquals(2, summary.headline().distinctViolatingRules());
        assertEquals(1, summary.headline().notEvaluatedPolicies());
    }

    private static Map<String, Object> otherVendorRow() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", "pol-x");
        m.put("name", "X-01");
        m.put("vendor", "X");
        m.put("sourceId", "dev-x");
        m.put("sourceName", "FW-JULIET-06");
        m.put("collectedAt", T0.toString());
        return m;
    }

    @Test
    void af19_theListingKeepsOnlyUnitsWithNoStoredSnapshotAsNotEvaluated() {
        var store = new ZoneMatrixServiceTest.Memory();
        var catalog = new MutableCatalog();
        PolicySnapshot stored = asa("dev-asa-01", T0, asaConfig(ACE_A, BIND_INSIDE));
        catalog.put(stored);
        catalog.put(fgt("dev-fgt-01", T0, fgtPolicy("1", "USER-TO-DB", "HOST-USER-10")));
        DeviceRepository devices = devices(
                device("dev-asa-01", "cisco_asa"), device("dev-asa-02", "cisco_asa"),
                device("dev-fgt-01", "fortinet"), device("dev-fgt-02", "fortinet"));
        var service = new ZoneMatrixService(store, new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return false; }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(T0, ZoneOffset.UTC), catalog, devices, null, null);

        Map<String, Object> listing = service.policies(ZoneMatrixService.View.NAMES, true);
        @SuppressWarnings("unchecked") List<Map<String, Object>> evaluable = (List<Map<String, Object>>) listing.get("policies");
        @SuppressWarnings("unchecked") List<Map<String, Object>> notEvaluated = (List<Map<String, Object>>) listing.get("not_evaluated");
        assertEquals(2, evaluable.size());
        assertEquals(List.of("device:dev-asa-02", "device:dev-fgt-02"),
                notEvaluated.stream().map(r -> (String) r.get("id")).sorted().toList(),
                "only the units without a stored snapshot are listed");
        for (Map<String, Object> row : notEvaluated) {
            assertEquals(ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON, row.get("reason"));
        }
        assertEquals("not evaluated: policy not collected", ZoneMatrixEvaluator.notEvaluatedReason("ASA"));
        assertEquals("POLICY_NOT_COLLECTED", ZoneMatrixEvaluator.notEvaluatedCoverageCode("FGT"));
    }

    // ------------------------------------------------------------------ AF-21

    @Test
    void af21_theVendorGateStillLeavesAnUnknownVendorNotEvaluated() {
        var env = new Env();
        env.catalog.views.add(otherVendorRow());
        env.publish();
        assertTrue(env.runs.rows.isEmpty());
        assertEquals(0, env.runService.submitCompletedCollections().size());
        assertEquals(1, env.runService.storedSummary().notEvaluated().size());
    }

    // ------------------------------------------------------------------ helpers (FortiGate and devices)

    private static final String FGT_HEADER =
            "#config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=0:user=admin\n";

    private static final String FGT_OBJECTS = """
            config system interface
                edit "port1"
                    set vdom "root"
                    set ip 192.0.2.1 255.255.255.128
                next
                edit "port3"
                    set vdom "root"
                    set ip 203.0.113.1 255.255.255.0
                next
            end
            config firewall address
                edit "all"
                next
                edit "HOST-USER-10"
                    set subnet 192.0.2.10 255.255.255.255
                next
                edit "HOST-USER-11"
                    set subnet 192.0.2.11 255.255.255.255
                next
                edit "HOST-DB-10"
                    set subnet 203.0.113.10 255.255.255.255
                next
            end
            config firewall service custom
                edit "PG"
                    set tcp-portrange 5432
                next
            end
            """;

    private static String fgtPolicy(String id, String name, String src) {
        return "    edit " + id + "\n        set name \"" + name + "\"\n        set srcintf \"port1\"\n"
                + "        set dstintf \"port3\"\n        set action accept\n        set srcaddr \"" + src + "\"\n"
                + "        set dstaddr \"HOST-DB-10\"\n        set schedule \"always\"\n        set service \"PG\"\n    next\n";
    }

    private static PolicySnapshot fgt(String deviceId, Instant collectedAt, String policies) {
        String text = FGT_HEADER + FGT_OBJECTS + "config firewall policy\n" + policies + "end\n";
        List<PolicySnapshot> all = FortiGatePolicyMapper.map(deviceId, "FW-TANGO-04", collectedAt.toString(),
                "artefact-" + deviceId, FortiGateConfigPolicyParser.parse(text));
        assertEquals(1, all.size());
        return all.get(0);
    }

    private static DeviceSummaryRecord device(String id, String vendorHint) {
        return new DeviceSummaryRecord(id, "gateway", vendorHint, DeviceEnrollmentState.ENROLLED,
                Optional.of("FW-TANGO-04"), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    private static DeviceRepository devices(DeviceSummaryRecord... all) {
        return new DeviceRepository() {
            @Override public Optional<com.securityexpert.nexus.ui2.persistence.device.DeviceRecord> find(String id) { return Optional.empty(); }
            @Override public Optional<com.securityexpert.nexus.ui2.persistence.device.EndpointRecord> findEndpoint(String id) { return Optional.empty(); }
            @Override public Optional<com.securityexpert.nexus.ui2.persistence.device.EndpointRecord> findEndpointByDeviceId(String id) { return Optional.empty(); }
            @Override public String registerDraft(com.securityexpert.nexus.ui2.persistence.device.DeviceDraft d, String a, String act) { return "x"; }
            @Override public boolean transitionEnrollmentState(String id, DeviceEnrollmentState f, DeviceEnrollmentState t, String a, String act) { return false; }
            @Override public boolean withdrawDraft(String id, String a, String act) { return false; }
            @Override public boolean setDisabled(String id, boolean d, String a, String act) { return false; }
            @Override public boolean recordConfirmSuccess(String id, com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts f, String a, String act) { return false; }
            @Override public Optional<com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts> findConfirmFacts(String id) { return Optional.empty(); }
            @Override public List<DeviceSummaryRecord> listAll() { return List.of(all); }
        };
    }
}
