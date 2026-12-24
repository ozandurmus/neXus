package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;

/**
 * The candidate list of a cleanup run read page by page: 3,431 synthetic unused rules, of which every fourth has no hit
 * recorded. Nothing contacts a device.
 */
class PolicyCleanupRunPagingTest {
    private static final Instant START = PolicyHygieneTest.NOW;
    private static final String ACTOR = "actor-admin";
    private static final int RULES = 3431;
    private static final int NO_HIT = RULES / 4;

    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private final MovingClock clock = new MovingClock(START.plus(Duration.ofHours(1)));
    private PolicySnapshot current = collected(0, rules(RULES));
    private int computations;
    private final PolicyProposalService proposals = new PolicyProposalService(ledger, id -> Optional.ofNullable(current),
            Clock.fixed(START.plus(Duration.ofHours(1)), ZoneOffset.UTC));
    private final PolicyCleanupRunService service = new PolicyCleanupRunService(runs, proposals, ledger, evidence(),
            () -> new PolicyScheduleSettingsService.Cleanup(7, true, 90), clock);

    private static final class MovingClock extends Clock {
        private Instant now;

        private MovingClock(Instant now) {
            this.now = now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private PolicyCleanupRunService.Evidence evidence() {
        return new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return Optional.ofNullable(current);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                computations++;
                var hygiene = PolicyHygiene.analyze(snapshot, 90, START, PolicyHygiene.TOTAL_WORK);
                var union = PolicyUnionCover.analyze(snapshot, hygiene);
                var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
                String observedFrom = START.minus(Duration.ofDays(200)).toString();
                Map<String, String> started = new HashMap<>();
                snapshot.sections().forEach(s -> s.rules().forEach(r -> started.put(r.id(), observedFrom)));
                return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot),
                        PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, Map.of(),
                        PolicyInsightsObservedNarrowerFacts.Result.NONE,
                        new PolicyObservationFacts.Result(true, true, observedFrom, started));
            }

            @Override
            public Map<String, String> logWords(String policyId, List<String> ruleIds) {
                return Map.of();
            }

            @Override
            public int unusedDays() {
                return 90;
            }

            @Override
            public int expiringHorizonDays() {
                return 14;
            }
        };
    }

    private static boolean noHit(int number) {
        return number % 4 == 0;
    }

    private static String id(int number) {
        return "r" + number;
    }

    private static List<Rule> rules(int count) {
        String old = START.minus(Duration.ofDays(400)).toString();
        return IntStream.rangeClosed(1, count).mapToObj(n -> {
            Rule base = cp(id(n), n, "Accept", "host", "any");
            Rule named = new Rule(base.id(), base.uuid(), n, String.format("RULE-TANGO-%04d", n), base.enabled(), base.source(),
                    base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras());
            return named.withHitCounts(noHit(n)
                    ? new HitCounts(0L, null, null, "mds", START.toString(), "zero", List.of())
                    : new HitCounts(5L, null, old, "mds", START.toString(), null, List.of()));
        }).toList();
    }

    private static PolicySnapshot collected(int days, List<Rule> rules) {
        PolicySnapshot base = cpSnapshot(cpSection("s1", null, rules.toArray(Rule[]::new)));
        Metadata m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
                m.name(), START.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()), base.sections(), base.objects());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> run(PolicyProposalService.Answer answer) {
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        return (Map<String, Object>) answer.body().get("cleanupRun");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> run, String key) {
        return (List<Map<String, Object>>) run.get(key);
    }

    private static List<String> ids(Map<String, Object> run, String key) {
        return list(run, key).stream().map(c -> (String) c.get("ruleId")).toList();
    }

    private String start() {
        return (String) run(service.create(ACTOR, current.metadata().id(), Map.of("flow", "UNUSED"))).get("runId");
    }

    private static PolicyCleanupRunService.Page page(int offset, String text, String lastHit) {
        return new PolicyCleanupRunService.Page(offset, 100, text, lastHit, false, false);
    }

    private Map<String, Object> read(String runId, int offset, String text, String lastHit) {
        return run(service.get(runId, page(offset, text, lastHit)));
    }

    /** Old last hit first, then no hit recorded, each in rule order. */
    private static List<String> expectedOrder() {
        List<String> order = new ArrayList<>();
        for (int n = 1; n <= RULES; n++) if (!noHit(n)) order.add(id(n));
        for (int n = 1; n <= RULES; n++) if (noHit(n)) order.add(id(n));
        return order;
    }

    @Test
    void everyCandidateIsReachedInOneStableOrderAndTheCountsAreOverAllOfThem() {
        String runId = start();
        List<String> seen = new ArrayList<>();
        for (int offset = 0; offset < RULES; offset += 100) {
            var page = read(runId, offset, "", null);
            assertEquals(RULES, page.get("candidatesTotal"));
            assertEquals(RULES, page.get("candidatesFiltered"));
            assertEquals((long) NO_HIT, page.get("candidatesNoHit"));
            assertEquals((long) RULES - NO_HIT, page.get("candidatesOldLastHit"));
            seen.addAll(ids(page, "candidates"));
        }
        assertEquals(expectedOrder(), seen);
        assertEquals(RULES, new HashSet<>(seen).size());
        assertEquals(31, list(read(runId, 3400, "", null), "candidates").size(), "the last page");
        assertEquals(List.of(), list(read(runId, 3500, "", null), "candidates"), "past the end is an empty page");
        assertEquals(ids(read(runId, 1000, "", null), "candidates"), ids(read(runId, 1000, "", null), "candidates"));

        var compatible = run(service.get(runId));
        assertEquals(1000, list(compatible, "candidates").size(), "without a page the answer keeps its first form");
        assertEquals(RULES, compatible.get("candidatesTotal"));
        assertNull(compatible.get("candidatesFiltered"));
    }

    @Test
    void theTextAndLastHitFiltersNarrowTheListAndCountWhatTheyMatch() {
        String runId = start();
        var byName = read(runId, 0, "tango-34", null);
        assertEquals(32, byName.get("candidatesFiltered"), "3400 to 3431");
        assertEquals(RULES, byName.get("candidatesTotal"));
        assertEquals((long) NO_HIT, byName.get("candidatesNoHit"), "the sub-list counts stay over all candidates");

        var none = read(runId, 800, "", "none");
        assertEquals(NO_HIT, none.get("candidatesFiltered"));
        assertEquals(NO_HIT - 800, list(none, "candidates").size());
        assertEquals(RULES - NO_HIT, read(runId, 0, "", "old").get("candidatesFiltered"));
        assertEquals(8, read(runId, 0, "tango-34", "none").get("candidatesFiltered"));
        assertEquals(List.of("r3431"), ids(read(runId, 0, "#3431", null), "candidates"));
    }

    @Test
    void aMaskedViewFiltersOnTheRuleNumberOnlySoANameCannotBeGuessed() {
        String runId = start();
        var guessed = run(service.get(runId, new PolicyCleanupRunService.Page(0, 100, "RULE-TANGO-0001", null, false, true)));
        assertEquals(0, guessed.get("candidatesFiltered"));
        assertEquals("NUMBER", guessed.get("candidatesFilterScope"));
        var hash = run(service.get(runId, new PolicyCleanupRunService.Page(0, 100, "#", null, false, true)));
        assertEquals(0, hash.get("candidatesFiltered"));
        var number = run(service.get(runId, new PolicyCleanupRunService.Page(0, 100, "3431", null, false, true)));
        assertEquals(List.of("r3431"), ids(number, "candidates"));
    }

    @Test
    void everyPreSelectedCandidateComesWithTheAnswerThatAsksForThemAlsoFromLaterPages() {
        String runId = start();
        var answer = run(service.get(runId, new PolicyCleanupRunService.Page(0, 100, "no such rule", null, true, false)));
        assertEquals(0, answer.get("candidatesFiltered"));
        var preselected = ids(answer, "preselectedCandidates");
        assertEquals(RULES - NO_HIT, preselected.size(), "whatever the filter shows");
        assertTrue(preselected.contains("r3431"), "a pre-selected rule on the last page of the old-last-hit rules");
        assertNull(read(runId, 0, "", null).get("preselectedCandidates"));
    }

    @Test
    void aSelectionFromThreePagesIsApprovedInOneStageAlsoBeyondTheFirstThousand() {
        String runId = start();
        List<String> order = expectedOrder();
        List<String> chosen = List.of(ids(read(runId, 0, "", null), "candidates").get(0),
                ids(read(runId, 1500, "", null), "candidates").get(0),
                ids(read(runId, 3400, "", null), "candidates").get(30));
        assertEquals(List.of(order.get(0), order.get(1500), order.get(3430)), chosen);

        var approved = run(service.approveStage(ACTOR, runId, selections(chosen)));

        assertEquals("WAITING_OBSERVATION", approved.get("phase"));
        var action = runs.find(runId).orElseThrow().steps().stream().filter(s -> "ACTION".equals(s.kind())).findFirst().orElseThrow();
        assertEquals(3, ledger.find(action.proposalId()).orElseThrow().items().size());
    }

    private static Map<String, Object> selections(List<String> ruleIds) {
        return Map.of("stage", 1, "selections",
                ruleIds.stream().<Object>map(id -> Map.of("ruleId", id, "option", "DISABLE_RULE")).toList());
    }

    @Test
    void moreThanAThousandAreRefusedAndTheRulesNotApprovedAreOfferedByANewRunOnly() {
        String runId = start();
        List<String> order = expectedOrder();

        var refused = service.approveStage(ACTOR, runId, selections(order.subList(0, 1001))).refusal();
        assertEquals("CLEANUP_SELECTION_INVALID", refused.code());
        assertTrue(refused.message().contains("at most 1000 rules; 1001 are selected"), refused.message());

        run(service.approveStage(ACTOR, runId, selections(order.subList(0, 1000))));
        assertEquals("CLEANUP_STATE_NOT_ALLOWED",
                service.approveStage(ACTOR, runId, selections(order.subList(1000, 1001))).refusal().code(),
                "stage 1 of a run is approved once");
        assertNull(read(runId, 0, "", null).get("candidates"), "an approved run lists no candidates");
        assertEquals(RULES, read(start(), 0, "", null).get("candidatesTotal"),
                "a new run lists every rule again, the approved ones too, until a collection shows the change");

        current = collected(1, current.sections().get(0).rules().stream()
                .map(r -> order.indexOf(r.id()) < 1000 ? disabled(r) : r).toList());
        assertEquals(RULES - 1000, read(start(), 0, "", null).get("candidatesTotal"));
    }

    private static Rule disabled(Rule r) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), false, r.source(), r.destination(), r.service(), r.application(),
                r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    @Test
    void pageReadsDoNotComputeAgainUntilTheStoredDataOrFiveMinutesHavePassed() {
        String runId = start();
        run(service.get(runId));
        int afterOpen = computations;
        for (int offset = 0; offset < 1000; offset += 100) read(runId, offset, "", null);
        assertEquals(afterOpen, computations);

        clock.now = clock.now.plus(Duration.ofMinutes(6));
        read(runId, 0, "", null);
        assertEquals(afterOpen + 1, computations);

        current = collected(1, rules(10));
        assertEquals(10, read(runId, 0, "", null).get("candidatesTotal"), "a new collection is computed at once");
        assertEquals(afterOpen + 2, computations);
    }

    @Test
    void thePageParametersAreOptionalBoundedAndRefusedWhenNotValid() {
        var none = PolicyCleanupRunService.Page.of(null, null, null, null, null, false);
        assertNull(none.page());
        assertNull(none.refusal());
        var clamped = PolicyCleanupRunService.Page.of("200", "5000", " x ", "none", "true", true).page();
        assertEquals(new PolicyCleanupRunService.Page(200, 200, "x", "none", true, true), clamped);
        assertEquals(100, PolicyCleanupRunService.Page.of("0", null, null, null, null, false).page().limit());
        for (var bad : List.of(PolicyCleanupRunService.Page.of("-1", null, null, null, null, false),
                PolicyCleanupRunService.Page.of("a", null, null, null, null, false),
                PolicyCleanupRunService.Page.of(null, "0", null, null, null, false),
                PolicyCleanupRunService.Page.of(null, null, null, "new", null, false),
                PolicyCleanupRunService.Page.of(null, null, "x".repeat(201), null, null, false))) {
            assertNotNull(bad.refusal());
            assertEquals("CLEANUP_PAGE_INVALID", bad.refusal().code());
        }
    }
}
