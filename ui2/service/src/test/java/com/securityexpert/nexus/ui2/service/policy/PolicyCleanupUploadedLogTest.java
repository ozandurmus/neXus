package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.pan;
import static com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysisTest.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Rules chosen from an uploaded log, stored once and shown as the one candidate of a NARROWING run. Synthetic data only. */
class PolicyCleanupUploadedLogTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ACTOR = "actor-admin", REASON = "Synthetic reason for a short log";
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-09T13:00:00Z"), ZoneOffset.UTC);

    /** Records go through JSON both ways, as through the database. */
    private static final class Choices implements PolicyCleanupUploadedLog.Store {
        final Map<String, String> stored = new LinkedHashMap<>();

        @Override
        public String save(String policyId, String actor, String fileName, Map<String, Object> record) {
            String id = "00000000-0000-4000-8000-00000000000" + stored.size();
            put(id, record);
            return id;
        }

        void put(String id, Map<String, Object> record) {
            try {
                stored.put(id, JSON.writeValueAsString(record));
            } catch (java.io.IOException impossible) {
                throw new IllegalStateException(impossible);
            }
        }

        @Override
        public Optional<Map<String, Object>> find(String analysisId) {
            return Optional.ofNullable(stored.get(analysisId)).map(text -> {
                try {
                    Map<String, Object> read = JSON.readValue(text, new TypeReference<LinkedHashMap<String, Object>>() {});
                    read.put("id", analysisId);
                    read.put("fileName", "synthetic.csv");
                    return read;
                } catch (java.io.IOException impossible) {
                    throw new IllegalStateException(impossible);
                }
            });
        }

        @Override
        public void delete(String analysisId, String actor) {
            stored.remove(analysisId);
        }
    }

    private PolicySnapshot current = broad();
    private final Choices choices = new Choices();
    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private final PolicyProposalService proposals = new PolicyProposalService(ledger, id -> Optional.ofNullable(current), CLOCK);
    /** What the usage ledger holds of the broad rule; null as while it holds no log of it. */
    private PolicyCleanupGate.Traffic traffic;
    private final Map<String, PolicySnapshot.PolicyObject> objects = objects();
    private final PolicyCleanupRunService service = service(runs, true);

    private PolicyCleanupRunService service(PolicyCleanupRunRepository repository, boolean on) {
        var out = new PolicyCleanupRunService(repository, proposals, ledger, new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return Optional.ofNullable(current);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                throw new AssertionError("an uploaded-log run never reads the ledger findings");
            }

            @Override
            public Map<String, String> logWords(String policyId, List<String> ruleIds) {
                return Map.of();
            }

            @Override
            public Map<String, PolicyCleanupGate.Traffic> traffic(String policyId, List<String> ruleIds) {
                return traffic == null ? Map.of() : Map.of("r1", traffic);
            }

            @Override
            public int unusedDays() {
                return 90;
            }

            @Override
            public int expiringHorizonDays() {
                return 14;
            }
        }, () -> new PolicyScheduleSettingsService.Cleanup(7, true, 90), CLOCK);
        out.uploadedLogNarrowing(on, choices);
        return out;
    }

    private static PolicyCleanupUploadedLog.Request several(String positions, String reason) {
        return new PolicyCleanupUploadedLog.Request("SEVERAL", positions, reason);
    }

    private PolicyCleanupUploadedLog.Chosen choose(String rows, PolicyCleanupUploadedLog.Request request) throws Exception {
        return PolicyCleanupUploadedLog.choose(current, run(current, rows), request);
    }

    private static String code(PolicyCleanupUploadedLog.Chosen chosen) {
        assertNull(chosen.record());
        return chosen.refusal().refusal().code();
    }

    private String start(String positions) throws Exception {
        var chosen = choose(FOUR, several(positions, REASON));
        var answer = service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null);
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        return (String) ((Map<?, ?>) answer.body().get("cleanupRun")).get("runId");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> view(String runId) {
        return (Map<String, Object>) service.get(runId).body().get("cleanupRun");
    }

    private Map<?, ?> candidate(String runId) {
        return (Map<?, ?>) ((List<?>) view(runId).get("narrowCandidates")).get(0);
    }

    private void excluded(String runId, String reason) {
        assertEquals(List.of(), view(runId).get("narrowCandidates"));
        assertEquals(Map.of(reason, 1), view(runId).get("excluded"));
    }

    @Test
    void theWholeSeveralChoiceIsTheOneCandidateOfTheRun() throws Exception {
        String runId = start("1,2,3");
        assertEquals("NARROWING", view(runId).get("flow"));
        assertEquals("UPLOADED_LOG", view(runId).get("narrowingSource"));
        var row = candidate(runId);
        assertEquals("r1", row.get("ruleId"));
        assertEquals(false, row.get("mayAllowUnobserved"));
        assertEquals(List.of(), row.get("warnings"));
        assertEquals(REASON, row.get("operatorReason"));
        var planned = (List<?>) row.get("plannedRules");
        assertEquals(3, planned.size());
        assertEquals(List.of("192.0.2.10-192.0.2.11"), ((Map<?, ?>) planned.get(0)).get("source"));
        assertEquals(List.of("tcp/443"), ((Map<?, ?>) planned.get(0)).get("service"));
        assertEquals(0, ((Number) row.get("leftOutRelations")).intValue());
    }

    @Test
    void aPartialChoiceSaysWhatItLeavesOutAndASingleRuleOnlyWhenExact() throws Exception {
        var row = candidate(start("1"));
        assertEquals(2, ((Number) row.get("coveredRelations")).intValue());
        assertEquals(2, ((Number) row.get("leftOutRelations")).intValue());
        assertEquals(List.of("PARTIAL_COVERAGE"), row.get("warnings"));

        var single = new PolicyCleanupUploadedLog.Request("SINGLE", null, REASON);
        assertEquals("SINGLE_RULE_NOT_SELECTABLE", code(choose(FOUR, single)));
        var chosen = choose(PolicyCleanupUploadedLogTest.row("192.0.2.10", "198.51.100.10", 443, EARLY)
                + PolicyCleanupUploadedLogTest.row("192.0.2.15", "198.51.100.10", 443, LATE), single);
        assertEquals("SINGLE", chosen.record().get("choice"));
        assertEquals(1, ((List<?>) chosen.record().get("rules")).size());
        assertEquals(0L, chosen.record().get("leftOutRelations"));
    }

    private static String row(String source, String destination, int port, String time) {
        return RuleTighteningAnalysisTest.row(source, destination, port, time);
    }

    @Test
    void everyRefusalHasItsClosedCode() throws Exception {
        assertEquals("NO_TRAFFIC_OBSERVED", code(choose("192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + ",deny\n", several("1", REASON))));
        assertEquals("MANUAL_REVIEW_REQUIRED", code(PolicyCleanupUploadedLog.choose(current, RuleTighteningAnalysis.analyze(current,
                OfflineAnalysisTest.csv(HEADER + FOUR), mapping(), "r1", TWO_DAYS.withMaxRules(2)), several("1", REASON))));
        assertEquals("VALIDATION_FAILED", code(PolicyCleanupUploadedLog.choose(current, Map.of("status", "VALIDATION_FAILED"), several("1", REASON))));
        assertEquals("NOT_ELIGIBLE", code(PolicyCleanupUploadedLog.choose(current, Map.of("status", "NOT_ELIGIBLE"), several("1", REASON))));
        assertEquals("NO_PROPOSED_RULES", code(PolicyCleanupUploadedLog.choose(current, Map.of("status", "INSUFFICIENT_EVIDENCE"), several("1", REASON))));
        assertEquals("CHOICE_INVALID", code(choose(FOUR, new PolicyCleanupUploadedLog.Request("BOTH", null, REASON))));
        for (String bad : new String[] {null, "", "0", "1,1", "4", "1, 2", "1,"}) {
            assertEquals("POSITIONS_INVALID", code(choose(FOUR, several(bad, REASON))), String.valueOf(bad));
        }
        assertEquals("POSITIONS_INVALID", code(choose(FOUR, new PolicyCleanupUploadedLog.Request("SINGLE", "1", REASON))));
        assertEquals("REASON_INVALID", code(choose(FOUR, several("1", "too short"))));
        String oneDay = row("192.0.2.10", "198.51.100.10", 443, EARLY);
        assertEquals("REASON_REQUIRED", code(choose(oneDay, several("1", "  "))));
        var withReason = choose(oneDay, several("1", REASON));
        assertEquals("INSUFFICIENT_EVIDENCE", withReason.record().get("status"));
        assertEquals(List.of("OBSERVATION_TOO_SHORT"), withReason.record().get("evidenceGaps"));
    }

    /** Product Owner, 2026-12-25, Q31 (a), condition 1: a log under 90 days may start a run, and its days and gaps are shown. */
    @Test
    void q31ConditionOneALogUnder90DaysStartsARunThatShowsItsDaysAndGaps() throws Exception {
        var chosen = choose(row("192.0.2.10", "198.51.100.10", 443, EARLY), several("1", REASON));
        var answer = service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null);
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        var row = candidate((String) ((Map<?, ?>) answer.body().get("cleanupRun")).get("runId"));
        assertEquals(1, ((Number) row.get("observedDays")).intValue());
        assertEquals(List.of("OBSERVATION_TOO_SHORT"), row.get("warnings"));
        assertEquals(REASON, row.get("operatorReason"));
    }

    /** Product Owner, 2026-12-25, Q31 (a), condition 2: without a reason nothing starts, also when the evidence has no gaps. */
    @Test
    void q31ConditionTwoWithoutAReasonNothingStartsOrIsStored() throws Exception {
        assertEquals(List.of(), run(current, FOUR).get("evidenceGaps"));
        for (String blank : new String[] {null, "", "   "}) {
            assertEquals("REASON_REQUIRED", code(choose(FOUR, several("1", blank))), String.valueOf(blank));
            assertEquals("REASON_REQUIRED", code(choose(FOUR, new PolicyCleanupUploadedLog.Request("SINGLE", null, blank))));
        }
        String id = current.metadata().id();
        var admin = controller(service, RoleToken.SECURITY_ADMIN);
        String shown = (String) ((PolicyResponse) admin.tighten(id, request(false, "")).getBody()).body().get("resultSha256");
        var refused = admin.sendToCleanup(id,
                request(false, ",\"choice\":\"SEVERAL\",\"positions\":\"1,2,3\",\"resultSha256\":\"" + shown + "\""));
        assertEquals(400, refused.getStatusCode().value());
        assertEquals("REASON_REQUIRED", ((Map<?, ?>) refused.getBody()).get("code"));
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());
    }

    @Test
    void theSwitchIsOnWithoutThePropertyAndFalseStillTurnsItOff() {
        String value = Arrays.stream(PolicyCleanupRunConfiguration.class.getDeclaredMethods())
                .filter(m -> m.getName().equals("policyCleanupRunService"))
                .flatMap(m -> Arrays.stream(m.getParameters()))
                .map(p -> p.getAnnotation(Value.class))
                .filter(v -> v != null && v.value().contains("uploaded-log-narrowing"))
                .findFirst().orElseThrow().value();
        var environment = new MockEnvironment();
        assertEquals("true", environment.resolveRequiredPlaceholders(value));
        environment.setProperty("ui2.policy-cleanup.uploaded-log-narrowing", "false");
        assertEquals("false", environment.resolveRequiredPlaceholders(value));
    }

    /** A result of {@code count} rules, about 3,600 characters of plan each, as the analysis would hand it over. */
    private static Map<String, Object> largeResult(int count) {
        List<String> sources = new ArrayList<>(), destinations = new ArrayList<>();
        for (int i = 0; i < 128; i++) {
            sources.add("192.0.2." + i * 2);
            destinations.add("198.51.100." + i * 2);
        }
        List<Map<String, Object>> proposed = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            proposed.add(Map.of("source", sources, "destination", destinations, "service", List.of("tcp/443"), "distinctFlows", 1));
        }
        return Map.of("status", "PROPOSED", "ruleId", "r1", "distinctFlows", count, "proposedRules", proposed,
                "evidence", Map.of("rowCount", count, "observedDays", 120), "evidenceGaps", List.of());
    }

    private static String positions(int count) {
        return java.util.stream.IntStream.rangeClosed(1, count).mapToObj(Integer::toString)
                .collect(java.util.stream.Collectors.joining(","));
    }

    @Test
    void aPlanOfFiftyThousandCharactersReachesTheLedgerAndIsReadBack() {
        var chosen = PolicyCleanupUploadedLog.choose(current, largeResult(16), several(positions(16), REASON));
        int length = PolicyCleanupUploadedLog.planText((List<?>) chosen.record().get("rules")).length();
        assertTrue(length > 50_000 && length < 500_000, String.valueOf(length));
        var created = service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null);
        assertTrue(created.isOk(), () -> String.valueOf(created.refusal()));
        String runId = (String) ((Map<?, ?>) created.body().get("cleanupRun")).get("runId");
        var planned = plans(runId);
        var answer = service.approveStage(ACTOR, runId, select("NARROW_RULE"));
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        assertEquals(planned, plan(runId).get("plannedRules"));
    }

    @Test
    void aPlanAboveTheLimitIsRefusedAndNeverCut() {
        assertEquals("PLAN_TOO_LARGE",
                code(PolicyCleanupUploadedLog.choose(current, largeResult(160), several(positions(160), REASON))));
    }

    @Test
    void aTypedReasonStaysAtTwoThousandCharacters() throws Exception {
        String runId = start("1,2,3");
        var answer = service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections",
                List.of(Map.of("ruleId", "r1", "option", "KEEP_WITH_REASON", "reason", "x".repeat(2001)))));
        assertEquals("PROPOSAL_ITEM_INVALID", answer.refusal().code());
    }

    @Test
    void aPlanWithRangesIsReadBackAsItWasWritten() {
        var rules = List.of(Map.of("position", 2, "source", List.of("192.0.2.10-192.0.2.20", "192.0.2.30"),
                        "destination", List.of("198.51.100.10"), "service", List.of("tcp/80-90", "udp/53")),
                Map.of("position", 3, "source", List.of("203.0.113.1"), "destination", List.of("198.51.100.1-198.51.100.2"),
                        "service", List.of("tcp/443")));
        assertEquals(rules, PolicyCleanupUploadedLog.parsePlan(PolicyCleanupUploadedLog.planText(rules)));
    }

    @Test
    void objectsThatCannotBeResolvedAreRefusedSinceAChangeOfThemWouldNotShow() throws Exception {
        var result = run(current, FOUR);
        var chosen = choose(FOUR, several("1", REASON)).record();
        var unknown = new LinkedHashMap<>(chosen);
        unknown.put("objectsHash", "UNKNOWN");
        assertEquals("OBJECTS_NOT_RESOLVED", PolicyCleanupUploadedLog.staleReason(current, unknown));
        var objects = objects();
        objects.put("cycle", new PolicySnapshot.PolicyObject("cycle", "OBJ-GROUP-02", "group", List.of("cycle"), List.of(), "RESOLVED"));
        current = snapshot(List.of(dated(rule("r1", "cycle", "any", "allow", true))), objects);
        assertEquals("OBJECTS_NOT_RESOLVED", PolicyCleanupUploadedLog.staleReason(current, chosen));
        assertEquals("OBJECTS_NOT_RESOLVED", code(PolicyCleanupUploadedLog.choose(current, result, several("1", REASON))));
    }

    @Test
    void whileTheSwitchIsOffNothingIsStored() throws Exception {
        var chosen = choose(FOUR, several("1", REASON));
        var refused = service(runs, false).createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null);
        assertEquals("UPLOADED_LOG_NARROWING_OFF", refused.refusal().code());
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());
    }

    @Test
    void aRunThatCannotBeCreatedLeavesNoStoredChoice() throws Exception {
        var broken = mock(PolicyCleanupRunRepository.class);
        when(broken.create(anyString(), any(), any())).thenThrow(new IllegalStateException("synthetic"));
        var chosen = choose(FOUR, several("1", REASON));
        assertThrows(IllegalStateException.class, () -> service(broken, true)
                .createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null));
        assertTrue(choices.stored.isEmpty());
        assertEquals("CLEANUP_WAIT_INVALID", service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv",
                chosen.record(), "91").refusal().code());
        current = pan(dated(rule("r1", "net", "any", "allow", true)));
        assertEquals("RULE_CHANGED", service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv",
                chosen.record(), "7").refusal().code());
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());
    }

    @Test
    void aChangedOrMissingRuleOrChoiceShowsNoCandidate() throws Exception {
        String runId = start("1");
        current = pan(dated(rule("r1", "net", "any", "allow", true)));
        excluded(runId, "RULE_CHANGED");
        current = pan(dated(rule("r1", "any", "any", "allow", false)));
        excluded(runId, "DISABLED_RULE");
        current = pan(dated(rule("r2", "any", "any", "allow", true)));
        excluded(runId, "BROAD_RULE_GONE");
        current = broad();
        assertEquals("r1", candidate(runId).get("ruleId"));

        String analysisId = choices.stored.keySet().iterator().next();
        Map<String, Object> tampered = new LinkedHashMap<>(choices.find(analysisId).orElseThrow());
        tampered.put("reason", "Another synthetic reason");
        choices.put(analysisId, tampered);
        excluded(runId, "ANALYSIS_CHANGED");
        choices.stored.clear();
        excluded(runId, "ANALYSIS_DELETED");
    }

    @Test
    void theRunStoresNoAddressAndTheLedgerSwitchStaysAsItIs() throws Exception {
        String runId = start("1,2,3");
        String detail = runs.runs.get(runId).steps().get(0).detailJson();
        assertTrue(detail.contains("\"narrowingSource\":\"UPLOADED_LOG\""), detail);
        assertTrue(detail.matches(".*\"choiceSha256\":\"[0-9a-f]{64}\".*"), detail);
        assertFalse(detail.matches("(?s).*[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}.*"), detail);
        // The ledger's own switch is untouched by the uploaded-log switch.
        assertEquals("LEDGER_NOT_VALIDATED",
                service.create(ACTOR, current.metadata().id(), Map.of("flow", "NARROWING")).refusal().code());
    }

    @Test
    void theMaskedViewHoldsNoAddressRuleNameOrReason() throws Exception {
        String runId = start("1,2,3");
        var masked = PolicyPrivacy.mask(Map.of("cleanupRun", view(runId)), "", new TopologyNamePseudonymizer(new byte[32]),
                new SubnetPreservingIpMasker(new byte[32]));
        String text = masked.toString();
        // The approver still reads on how many days the log has traffic.
        assertTrue(text.contains("observedDays=2"), text);
        for (String raw : List.of("192.0.2.", "198.51.100.", "OBJ-RULE-r1", REASON)) assertFalse(text.contains(raw), raw);
        assertTrue(text.contains("tcp/443") && text.contains("reason present") && text.contains("UPLOADED_LOG"), text);
    }

    @Test
    void theStoredChoiceIsNotReadAsAnOfflineAnalysis() {
        var transactions = mock(TransactionBoundary.class);
        when(transactions.<Optional<String>>inTransaction(any())).thenReturn(Optional.of("{\"mode\":\"RULE_TIGHTENING_CHOICE\"}"));
        var analyses = new OfflineAnalysisService(transactions, JSON);
        assertTrue(analyses.find("synthetic").isEmpty());
        assertTrue(analyses.findChoice("synthetic").isPresent());
    }

    // --------------------------------------------- approval, observation, gates

    private static final Instant DAY0 = Instant.parse("2026-10-09T12:00:00Z");

    private PolicySnapshot at(int days, Rule... rules) {
        PolicySnapshot base = pan(rules);
        var m = base.metadata();
        return new PolicySnapshot(new PolicySnapshot.Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(),
                m.containerName(), m.name(), DAY0.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()),
                base.sections(), objects, base.failures());
    }

    private static Rule copy(Rule r, String id, Boolean enabled, Cell source, Cell destination, Cell service, Long hits) {
        return new Rule(id, "uuid-" + id, r.number(), "OBJ-RULE-" + id, enabled, source, destination, service, r.application(),
                r.action(), r.log(), r.comment(), r.extras(),
                hits == null ? null : new HitCounts(hits, null, null, "mds", DAY0.toString(), null, List.of()));
    }

    private static Rule broadRule(boolean enabled, long hits) {
        Rule r = dated(rule("r1", "any", "any", "allow", true));
        return copy(r, "r1", enabled, r.source(), r.destination(), r.service(), hits);
    }

    /** The rule an administrator writes for one planned rule. */
    private Rule narrower(String id, Map<?, ?> plan) {
        Rule r = dated(rule("r1", "any", "any", "allow", true));
        return copy(r, id, true, planCell(id, "source", plan), planCell(id, "destination", plan), planCell(id, "service", plan), null);
    }

    private Cell planCell(String id, String dimension, Map<?, ?> plan) {
        List<String> ids = new ArrayList<>();
        for (Object value : (List<?>) plan.get(dimension)) {
            String entry = (String) value, object = id + "-" + dimension + "-" + ids.size();
            String[] part = entry.split("/");
            objects.put(object, dimension.equals("service")
                    ? new PolicySnapshot.PolicyObject(object, "OBJ-TEST-" + object, "service", List.of(),
                            List.of("protocol: " + part[0], "port: " + part[1]), "RESOLVED")
                    : new PolicySnapshot.PolicyObject(object, "OBJ-TEST-" + object, "address", List.of(),
                            List.of((entry.contains("-") ? "ip-range: " : "ip-netmask: ") + entry), "RESOLVED"));
            ids.add(object);
        }
        return new Cell(ids, false);
    }

    private static Map<String, Object> select(String option) {
        return Map.of("stage", 1, "selections", List.of(Map.of("ruleId", "r1", "option", option)));
    }

    private List<Map<?, ?>> plans(String runId) {
        List<Map<?, ?>> out = new ArrayList<>();
        for (Object value : (List<?>) candidate(runId).get("plannedRules")) out.add((Map<?, ?>) value);
        return out;
    }

    /** An approved stage 1 and the narrower rules the administrator would write, in planned order. */
    private record Approved(String runId, List<Rule> rules) {}

    private Approved approved(String runId) {
        var plans = plans(runId);
        var answer = service.approveStage(ACTOR, runId, select("NARROW_RULE"));
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        List<Rule> rules = new ArrayList<>();
        for (int i = 0; i < plans.size(); i++) rules.add(narrower("n" + (i + 1), plans.get(i)));
        return new Approved(runId, rules);
    }

    private void collect(int days, List<Rule> above, Rule broad, Rule... below) {
        List<Rule> all = new ArrayList<>(above);
        all.add(broad);
        all.addAll(List.of(below));
        current = at(days, all.toArray(Rule[]::new));
        proposals.observeCompletedCollections();
        service.observeAll();
    }

    private Map<?, ?> plan(String runId) {
        return (Map<?, ?>) view(runId).get("uploadedPlan");
    }

    private Map<?, ?> gate(String runId) {
        return (Map<?, ?>) ((List<?>) view(runId).get("gate")).get(0);
    }

    private Map<String, Object> reportBlock(String runId) {
        String proposalId = runs.runs.get(runId).steps().stream()
                .filter(s -> PolicyCleanupRunRepository.KIND_ACTION.equals(s.kind())).findFirst().orElseThrow().proposalId();
        return service.reportBlock(proposalId).orElseThrow();
    }

    private void throughAllStages(Approved run) {
        collect(1, run.rules(), broadRule(true, 5));
        collect(10, run.rules(), broadRule(true, 5));
        traffic = new PolicyCleanupGate.Traffic(null, LocalDate.ofInstant(DAY0.plus(Duration.ofDays(60)), ZoneOffset.UTC));
        assertEquals("PASS", gate(run.runId()).get("result"), () -> String.valueOf(gate(run.runId())));
        assertTrue(service.approveStage(ACTOR, run.runId(), Map.of("stage", 2)).isOk());
        collect(11, run.rules(), broadRule(false, 5));
        collect(30, run.rules(), broadRule(false, 5));
        assertEquals("PASS", gate(run.runId()).get("result"), () -> String.valueOf(gate(run.runId())));
        assertTrue(service.approveStage(ACTOR, run.runId(), Map.of("stage", 3)).isOk());
        current = at(31, run.rules().toArray(Rule[]::new));
        proposals.observeCompletedCollections();
        service.observeAll();
        assertEquals("CLOSED_COMPLETE", view(run.runId()).get("runState"));
    }

    @Test
    void threeRulesGoThroughAllStagesAlsoWithoutTheStoredChoiceAndTheSwitch() throws Exception {
        var run = approved(start("1,2,3"));
        choices.stored.clear();
        var plan = plan(run.runId());
        assertEquals(3, ((List<?>) plan.get("plannedRules")).size());
        assertEquals(Map.of("found", 0, "planned", 3), plan.get("observedRules"));
        assertEquals("ANALYSIS_DELETED", plan.get("operatorReasonState"));
        assertTrue(((List<?>) plan.get("warnings")).contains("NOT_PROOF_OF_UNUSED"));
        var rows = (List<?>) reportBlock(run.runId()).get("narrowRules");
        assertEquals(3, rows.size());
        assertEquals(List.of("192.0.2.10-192.0.2.11"), ((Map<?, ?>) rows.get(0)).get("source"));
        // The switch stops new approvals only.
        service.uploadedLogNarrowing(false, choices);
        throughAllStages(run);
    }

    @Test
    void theSingleRuleGoesThroughAllStages() throws Exception {
        var chosen = choose(row("192.0.2.10", "198.51.100.10", 443, EARLY) + row("192.0.2.15", "198.51.100.10", 443, LATE),
                new PolicyCleanupUploadedLog.Request("SINGLE", null, REASON));
        var created = service.createFromUploadedLog(ACTOR, current.metadata().id(), "synthetic.csv", chosen.record(), null);
        var run = approved((String) ((Map<?, ?>) created.body().get("cleanupRun")).get("runId"));
        assertEquals(1, run.rules().size());
        throughAllStages(run);
    }

    @Test
    void onlyExactlyThePlannedRulesDirectlyAboveAreObserved() throws Exception {
        var run = approved(start("1,2,3"));
        Rule n1 = run.rules().get(0), n2 = run.rules().get(1), n3 = run.rules().get(2);
        String id = run.runId();

        // One rule missing above, and written below the broad rule instead.
        collect(1, List.of(n1, n2), broadRule(true, 5), n3);
        assertEquals(Map.of("found", 2, "planned", 3), plan(id).get("observedRules"));
        assertEquals("NOT_OBSERVED_YET", plan(id).get("observation"));
        assertEquals("MERGED_RULE_NOT_OBSERVED", gate(id).get("reason"));
    }

    @Test
    void aPlannedRangeIsRecognisedWhenTheNewRuleHoldsItsAddressesOneByOne() throws Exception {
        var run = approved(start("1,2,3"));
        Rule n1 = run.rules().get(0);
        for (String host : List.of("192.0.2.10", "192.0.2.11")) {
            objects.put(host, new PolicySnapshot.PolicyObject(host, "OBJ-TEST-" + host, "address", List.of(),
                    List.of("ip-netmask: " + host + "/32"), "RESOLVED"));
        }
        Rule hosts = copy(n1, "n1", true, new Cell(List.of("192.0.2.10", "192.0.2.11"), false), n1.destination(), n1.service(), null);
        collect(1, List.of(hosts, run.rules().get(1), run.rules().get(2)), broadRule(true, 5));
        assertEquals("CREATED_OBSERVED", plan(run.runId()).get("observation"));
    }

    @Test
    void anExtraADuplicateOrAWrongRuleFailsClosedAndCannotBeOverridden() throws Exception {
        var run = approved(start("1,2,3"));
        Rule n1 = run.rules().get(0), n2 = run.rules().get(1), n3 = run.rules().get(2);
        String id = run.runId();
        Rule extra = copy(n1, "x1", true, n1.source(), n2.destination(), n1.service(), null);
        Rule twice = copy(n1, "n1b", true, n1.source(), n1.destination(), n1.service(), null);
        Rule wrong = copy(n3, "n3", true, n3.source(), n1.destination(), n3.service(), null);

        collect(1, List.of(extra, n1, n2, n3), broadRule(true, 5));
        assertEquals("MERGED_RULE_DRIFTED", gate(id).get("reason"));
        collect(2, List.of(twice, n1, n2, n3), broadRule(true, 5));
        assertEquals("MERGED_RULE_AMBIGUOUS", gate(id).get("reason"));
        collect(3, List.of(n1, n2, wrong), broadRule(true, 5));
        assertEquals("MERGED_RULE_DRIFTED", gate(id).get("reason"));
        assertEquals(false, gate(id).get("overridable"));
        String itemId = (String) gate(id).get("itemId");
        var forced = service.approveStage(ACTOR, id, Map.of("stage", 2, "overrides",
                List.of(Map.of("itemId", itemId, "reason", REASON))));
        assertEquals("MERGED_RULE_DRIFTED", forced.refusal().code());
    }

    @Test
    void aLaterChangeOfAnyNewRuleANewHitOrALoggedFlowHoldsTheGate() throws Exception {
        var run = approved(start("1,2,3"));
        Rule n1 = run.rules().get(0), n2 = run.rules().get(1), n3 = run.rules().get(2);
        String id = run.runId();
        Rule disabledOld = copy(n1, "off", false, n1.source(), n1.destination(), n1.service(), null);
        // A disabled rule between the new ones is ignored, and their order does not matter.
        collect(1, List.of(n3, disabledOld, n1, n2), broadRule(true, 5));
        assertEquals("CREATED_OBSERVED", plan(id).get("observation"));
        LocalDate covered = LocalDate.ofInstant(DAY0.plus(Duration.ofDays(60)), ZoneOffset.UTC);

        collect(10, run.rules(), broadRule(true, 5));
        assertEquals("LOGS_UNKNOWN", gate(id).get("reason"));
        traffic = new PolicyCleanupGate.Traffic(DAY0.plus(Duration.ofDays(5)), covered);
        assertEquals("NEW_LOGGED_FLOWS", gate(id).get("reason"));
        traffic = new PolicyCleanupGate.Traffic(null, covered);
        collect(11, run.rules(), broadRule(true, 6));
        assertEquals("NEW_HITS", gate(id).get("reason"));

        Rule off = copy(n2, "n2", false, n2.source(), n2.destination(), n2.service(), null);
        collect(12, List.of(n1, off, n3), broadRule(true, 5));
        assertEquals("MERGED_RULE_CHANGED", gate(id).get("reason"));
        Rule changed = copy(n3, "n3", true, n3.source(), n1.destination(), n3.service(), null);
        collect(13, List.of(n1, n2, changed), broadRule(true, 5));
        assertEquals("MERGED_RULE_CHANGED", gate(id).get("reason"));
        collect(14, run.rules(), broadRule(true, 5));
        assertEquals("PASS", gate(id).get("result"), () -> String.valueOf(gate(id)));
    }

    @Test
    void approvalNeedsTheSwitchAndTheAnalysedRule() throws Exception {
        String runId = start("1,2,3");
        assertEquals("UPLOADED_LOG_NARROWING_OFF",
                service(runs, false).approveStage(ACTOR, runId, select("NARROW_RULE")).refusal().code());
        current = pan(dated(rule("r1", "net", "any", "allow", true)));
        assertEquals("RULE_CHANGED", service.approveStage(ACTOR, runId, select("NARROW_RULE")).refusal().code());
        current = pan(dated(rule("r1", "any", "any", "allow", false)));
        assertEquals("DISABLED_RULE", service.approveStage(ACTOR, runId, select("NARROW_RULE")).refusal().code());
        current = broad();
        assertEquals("CLEANUP_SELECTION_INVALID", service.approveStage(ACTOR, runId, select("DELETE_RULE")).refusal().code());
        choices.stored.clear();
        assertEquals("ANALYSIS_DELETED", service.approveStage(ACTOR, runId, select("NARROW_RULE")).refusal().code());
        assertEquals("OPEN", view(runId).get("runState"));
    }

    @Test
    void theApprovedRunAndItsReportAreMaskedAndItsStepsHoldNoAddress() throws Exception {
        var run = approved(start("1,2,3"));
        collect(1, run.rules(), broadRule(true, 5));
        for (var step : runs.runs.get(run.runId()).steps()) {
            assertFalse(step.detailJson().matches("(?s).*[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}.*"), step.detailJson());
        }
        var names = new TopologyNamePseudonymizer(new byte[32]);
        String shown = String.valueOf(PolicyCleanupRunPrivacy.mask(view(run.runId()), "cleanupRun", names))
                + PolicyCleanupRunPrivacy.mask(reportBlock(run.runId()), "cleanupRun", names);
        for (String raw : List.of("192.0.2.", "198.51.100.", "OBJ-RULE-r1", REASON)) assertFalse(shown.contains(raw), raw);
        assertTrue(shown.contains("tcp/443") && shown.contains("reason present"), shown);
    }

    // ----------------------------------------------------------------- route

    private OfflineAnalysisController controller(PolicyCleanupRunService cleanup, String... roles) {
        var policies = mock(PolicyQueryService.class);
        when(policies.find(current.metadata().id())).thenReturn(Optional.of(current));
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> {
            Set<?> required = call.getArgument(1);
            boolean held = List.of(roles).stream().anyMatch(required::contains);
            return new RbacEvaluator.Decision(held ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED, Optional.of("test"),
                    Optional.empty(), Optional.empty());
        });
        return new OfflineAnalysisController(policies, mock(OfflineAnalysisService.class), rbac, new PolicyBulkhead(),
                mock(OfflineRuleBinder.class), cleanup);
    }

    private MockHttpServletRequest request(boolean masked, String extra) {
        return request(masked, extra, HEADER + FOUR);
    }

    private MockHttpServletRequest request(boolean masked, String extra, String data) {
        var request = new MockHttpServletRequest("POST", "/api/v2/policy/policies/p1/rule-tightening/cleanup-run");
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, ACTOR);
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, masked);
        request.setContentType("multipart/form-data; boundary=SyntheticBoundary");
        String mapping = "{\"source\":\"src\",\"destination\":\"dst\",\"port\":\"port\",\"protocol\":\"proto\",\"rule\":\"rule\","
                + "\"time\":\"time\",\"action\":\"action\",\"ruleId\":\"r1\"" + extra + "}";
        request.setContent(("--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping
                + "\r\n--SyntheticBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\"\r\n"
                + "Content-Type: text/csv\r\n\r\n" + data + "\r\n--SyntheticBoundary--\r\n")
                        .getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @Test
    void leftOutDestinationsReachTheRunAsAGapAndTheirListIsNotStored() {
        String id = current.metadata().id();
        String data = ANSWERS + FOUR.replace(",allow\n", ",allow,5\n") + answered("203.0.113.9", "198.51.100.40", 23, "tcp", LATE, "0");
        String keys = ",\"replies\":\"back\",\"leaveOutUnanswered\":\"true\"";
        var admin = controller(service, RoleToken.SECURITY_ADMIN);
        String shown = (String) ((PolicyResponse) admin.tighten(id, request(false, keys, data)).getBody()).body().get("resultSha256");
        String chosen = ",\"choice\":\"SEVERAL\",\"positions\":\"1,2\",\"reason\":\"" + REASON + "\",\"resultSha256\":\"" + shown + "\"";
        var without = admin.sendToCleanup(id, request(false, chosen + ",\"replies\":\"back\"", data));
        assertEquals("RESULT_CHANGED", ((Map<?, ?>) without.getBody()).get("code"));

        var created = admin.sendToCleanup(id, request(false, chosen + keys, data));
        assertEquals(201, created.getStatusCode().value(), String.valueOf(created.getBody()));
        String stored = choices.stored.values().iterator().next();
        assertTrue(stored.contains("UNANSWERED_LEFT_OUT"), stored);
        assertFalse(stored.contains("198.51.100.40") || stored.contains("unansweredEndpoints"), stored);
        String runId = runs.runs.keySet().iterator().next();
        assertTrue(((List<?>) candidate(runId).get("warnings")).contains("UNANSWERED_LEFT_OUT"));
        var approved = service.approveStage(ACTOR, runId, select("NARROW_RULE"));
        assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
        assertTrue(((List<?>) plan(runId).get("warnings")).contains("UNANSWERED_LEFT_OUT"));
    }

    @Test
    void theEntryLimitOfTheShownResultMustBeSentAgain() {
        String id = current.metadata().id();
        String keys = ",\"maxEntries\":\"1\"";
        var admin = controller(service, RoleToken.SECURITY_ADMIN);
        String shown = (String) ((PolicyResponse) admin.tighten(id, request(false, keys)).getBody()).body().get("resultSha256");
        String chosen = ",\"choice\":\"SEVERAL\",\"positions\":\"1,2\",\"reason\":\"" + REASON + "\",\"resultSha256\":\"" + shown + "\"";
        var without = admin.sendToCleanup(id, request(false, chosen));
        assertEquals("RESULT_CHANGED", ((Map<?, ?>) without.getBody()).get("code"));
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());
        var created = admin.sendToCleanup(id, request(false, chosen + keys));
        assertEquals(201, created.getStatusCode().value(), String.valueOf(created.getBody()));
    }

    @Test
    void theRouteNeedsBothPermissionsAndTheSwitch() {
        String id = current.metadata().id();
        String chosen = ",\"choice\":\"SEVERAL\",\"positions\":\"1,2\",\"reason\":\"" + REASON + "\"";
        for (String role : new String[] {RoleToken.POLICY_ENGINEER, RoleToken.ONBOARDING_ADMIN}) {
            assertEquals(403, controller(service, role).sendToCleanup(id, request(false, chosen)).getStatusCode().value(), role);
        }
        var admin = controller(service, RoleToken.SECURITY_ADMIN);
        assertEquals(403, admin.sendToCleanup(id, request(true, chosen)).getStatusCode().value());
        var off = controller(service(runs, false), RoleToken.SECURITY_ADMIN).sendToCleanup(id, request(false, chosen));
        assertEquals(409, off.getStatusCode().value());
        assertEquals("UPLOADED_LOG_NARROWING_OFF", ((Map<?, ?>) off.getBody()).get("code"));
        String shown = (String) ((PolicyResponse) admin.tighten(id, request(false, "")).getBody()).body().get("resultSha256");
        for (String stale : new String[] {"", ",\"resultSha256\":\"" + "0".repeat(64) + "\""}) {
            var changed = admin.sendToCleanup(id, request(false, chosen + stale));
            assertEquals(409, changed.getStatusCode().value());
            assertEquals("RESULT_CHANGED", ((Map<?, ?>) changed.getBody()).get("code"));
        }
        String sha = ",\"resultSha256\":\"" + shown + "\"";
        var noReason = admin.sendToCleanup(id, request(false, ",\"choice\":\"SEVERAL\",\"positions\":\"1\"" + sha));
        assertEquals("REASON_REQUIRED", ((Map<?, ?>) noReason.getBody()).get("code"));
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());

        for (String practical : new String[]{",\"practical\":\"true\"", ",\"practicalOff\":\"RARE_FLOW\""}) {
            var refused = admin.sendToCleanup(id, request(false, chosen + sha + practical));
            assertEquals(400, refused.getStatusCode().value());
            assertEquals("PRACTICAL_NOT_SENDABLE", ((Map<?, ?>) refused.getBody()).get("code"));
        }
        assertTrue(choices.stored.isEmpty() && runs.runs.isEmpty());

        var created = admin.sendToCleanup(id, request(false, chosen + sha + ",\"waitDays\":\"10\""));
        assertEquals(201, created.getStatusCode().value(), String.valueOf(created.getBody()));
        assertEquals(1, choices.stored.size());
        assertEquals(10, runs.runs.values().iterator().next().header().waitDays());

        var tightened = (PolicyResponse) admin.tighten(id, request(false, "")).getBody();
        assertEquals(true, tightened.body().get("canSendToCleanup"));
        var engineer = (PolicyResponse) controller(service, RoleToken.POLICY_ENGINEER).tighten(id, request(false, "")).getBody();
        assertEquals(false, engineer.body().get("canSendToCleanup"));
        var multipart = request(false, chosen);
        multipart.setRequestURI("/api/v2/policy/policies/p1/rule-tightening/cleanup-run");
        assertFalse(new OfflineMultipartConfiguration().multipartResolver().isMultipart(multipart), "streamed after the gates");
    }
}
