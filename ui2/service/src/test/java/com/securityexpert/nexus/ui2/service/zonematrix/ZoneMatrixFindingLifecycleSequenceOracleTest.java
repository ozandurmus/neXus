package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.CoverageItem;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.EvaluationResult;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.FindingIdentity;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.NotApplicableSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.RuleEvaluation;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.VersionCitation;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Finding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.KnownFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.ResolutionReason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Result;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Status;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Transition;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Multi-run sequence oracle for the finding lifecycle (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9; ZM-25, ZM-34,
 * ZM-36 second half, ZM-42).
 *
 * <p>{@link ZoneMatrixFindingLifecycleTest} pins each rule with one hand-built case. This class runs the lifecycle the
 * way the run service does: the persisted result of run N is the known set of run N+1, over many runs, with matrix
 * versions changing, incomplete runs, undecided outcomes, pair sets that grow and shrink, and rules that disappear and
 * return. Production output is compared after every run with an independent model written from section 5.9 and the
 * numbered rules of the class javadoc (it shares no code with the implementation), and with invariants asserted
 * directly on the production output. Fixed seeds; no Spring, no database, no clock. Synthetic names only.</p>
 */
class ZoneMatrixFindingLifecycleSequenceOracleTest {
    private static final String POLICY = "POL-ALPHA";
    private static final String FLAG_DENY = "COVERED_BY_EARLIER_DENY";
    private static final String UNKNOWN_OUTCOME = "SOMETHING_NEW";
    private static final String UID_A = "00000000-0000-4000-8000-00000000000a";
    private static final String UID_B = "00000000-0000-4000-8000-00000000000b";
    private static final String UID_LOWER = "0000000a-0000-4000-8000-0000000000ab";
    private static final String UID_UPPER = UID_LOWER.toUpperCase();
    private static final List<String> PAIRS = List.of("ZONE-1->ZONE-2", "ZONE-3->ZONE-4", "ZONE-5->ZONE-6");
    private static final Instant T0 = Instant.parse("2026-11-01T08:00:00Z");
    private static final int SEQUENCES = 300;
    private static final int RUNS = 12;
    private static final long SEED_BASE = 20261129L;

    // ---- rule pool and builders -----------------------------------------------------------------------------------

    private record RuleDef(String uid, List<String> path) {
        String label() {
            return uid + (path.isEmpty() ? "" : " under " + path);
        }
    }

    /** Six rules: a plain one, one under an inline parent path, two uids that differ only by case, two by a leading zero. */
    private static final List<RuleDef> POOL = List.of(
            new RuleDef(UID_A, List.of()),
            new RuleDef(UID_B, List.of("parent-1")),
            new RuleDef(UID_LOWER, List.of()),
            new RuleDef(UID_UPPER, List.of()),
            new RuleDef("007", List.of()),
            new RuleDef("07", List.of()));

    private static FindingIdentity id(RuleDef rule, List<String> pairs) {
        return new FindingIdentity(POLICY, rule.uid(), rule.path(), pairs);
    }

    private static FindingIdentity id(String uid, String... pairs) {
        return new FindingIdentity(POLICY, uid, List.of(), List.of(pairs));
    }

    private static KnownFinding open(FindingIdentity id, Instant first, Instant anyVersion, Instant last, String version) {
        return new KnownFinding(id, Status.OPEN, first, anyVersion, last, "VIOLATION", Set.of(), version);
    }

    private static RuleEvaluation eval(FindingIdentity id, String outcome, Set<String> flags) {
        return new RuleEvaluation(id, "rule-" + id.ruleUid(), id.ruleUid(), 1, "RULE-ONE", "sec-1", "SECTION-1",
                id.inlineParentPath(), List.of("FW-TANGO-04"), List.of(), List.of(), outcome, "reason-" + outcome,
                "HIGH", flags, null, List.of(), List.of(), List.of(), "ORIGINAL");
    }

    private static EvaluationResult run(
            String version, String coverage, boolean evaluated, int failures, List<RuleEvaluation> rules) {
        List<CoverageItem> items = "COMPLETE".equals(coverage) ? List.of() : List.of(new CoverageItem("ITEM", "item"));
        return new EvaluationResult(
                ZoneMatrixEvaluator.ENGINE_VERSION, new VersionCitation(version, 1, "sha-" + version), POLICY,
                "POLICY-NAME", "src-1", "SOURCE-1", "cont-1", "CONTAINER-1", "CP", T0.toString(), List.of(), evaluated,
                null, coverage, items, failures, Map.of(), new NotApplicableSummary(0, 0, 0, 0, 0, List.of()), null,
                rules, List.of(), false, 0L, 0L);
    }

    // ---- generator ------------------------------------------------------------------------------------------------

    private enum Kind { VIOLATION, COMPLIANT, NOT_EVALUABLE, UNKNOWN, NOT_APPLICABLE, UNKNOWN_STRING, ABSENT }

    /** What one rule reports in one run; {@code pairOrder} is the (possibly unsorted) pair list of a violation. */
    private record RuleState(Kind kind, List<String> pairOrder, boolean denyFlag) {
        Set<String> pairs() {
            return Set.copyOf(pairOrder);
        }

        String outcome() {
            return switch (kind) {
                case VIOLATION -> "VIOLATION";
                case COMPLIANT -> "COMPLIANT";
                case NOT_EVALUABLE -> "NOT_EVALUABLE";
                case UNKNOWN -> "UNKNOWN";
                case NOT_APPLICABLE -> "NOT_APPLICABLE";
                case UNKNOWN_STRING -> UNKNOWN_OUTCOME;
                case ABSENT -> throw new IllegalStateException("absent rule has no outcome");
            };
        }
    }

    private record RunSpec(
            String version, String coverage, boolean evaluated, int failures, Instant now, List<RuleState> states,
            List<Integer> evalOrder) {
        boolean complete() {
            return evaluated && "COMPLETE".equals(coverage) && failures == 0;
        }

        EvaluationResult toRun() {
            List<RuleEvaluation> rules = new ArrayList<>();
            for (int idx : evalOrder) {
                RuleState s = states.get(idx);
                RuleDef d = POOL.get(idx);
                if (s.kind() == Kind.ABSENT) continue;
                if (s.kind() == Kind.VIOLATION) {
                    rules.add(eval(id(d, s.pairOrder()), "VIOLATION", s.denyFlag() ? Set.of(FLAG_DENY) : Set.of()));
                } else {
                    rules.add(eval(id(d, List.of()), s.outcome(), Set.of()));
                }
            }
            return run(version, coverage, evaluated, failures, rules);
        }
    }

    private static List<RunSpec> plan(long seed) {
        Random rnd = new Random(seed);
        List<RunSpec> runs = new ArrayList<>();
        int versionNo = 1;
        Instant now = T0;
        List<List<String>> lastPairs = new ArrayList<>();
        for (int i = 0; i < POOL.size(); i++) lastPairs.add(null);
        for (int r = 0; r < RUNS; r++) {
            if (r > 0 && rnd.nextDouble() < 0.25) versionNo++;
            now = now.plusSeconds(1 + rnd.nextInt(3 * 86_400));
            double c = rnd.nextDouble();
            String coverage = "COMPLETE";
            boolean evaluated = true;
            int failures = 0;
            if (c >= 0.68 && c < 0.78) coverage = "INCOMPLETE";
            else if (c >= 0.78 && c < 0.85) evaluated = false;
            else if (c >= 0.85 && c < 0.95) failures = 1 + rnd.nextInt(3);
            else if (c >= 0.95) coverage = "SOMETHING_NEW";
            List<RuleState> states = new ArrayList<>();
            for (int i = 0; i < POOL.size(); i++) {
                double p = rnd.nextDouble();
                if (p < 0.40) {
                    List<String> pairs;
                    if (lastPairs.get(i) != null && rnd.nextDouble() < 0.5) {
                        pairs = lastPairs.get(i);
                    } else {
                        int mask = 1 + rnd.nextInt(7);
                        pairs = new ArrayList<>();
                        for (int b = 0; b < PAIRS.size(); b++) if ((mask & (1 << b)) != 0) pairs.add(PAIRS.get(b));
                    }
                    List<String> ordered = new ArrayList<>(pairs);
                    Collections.shuffle(ordered, rnd);
                    lastPairs.set(i, List.copyOf(ordered));
                    states.add(new RuleState(Kind.VIOLATION, List.copyOf(ordered), rnd.nextDouble() < 0.3));
                } else {
                    Kind k = p < 0.55 ? Kind.COMPLIANT
                            : p < 0.63 ? Kind.NOT_EVALUABLE
                            : p < 0.71 ? Kind.UNKNOWN
                            : p < 0.77 ? Kind.NOT_APPLICABLE
                            : p < 0.80 ? Kind.UNKNOWN_STRING
                            : Kind.ABSENT;
                    states.add(new RuleState(k, List.of(), false));
                }
            }
            List<Integer> order = new ArrayList<>();
            for (int i = 0; i < POOL.size(); i++) order.add(i);
            Collections.shuffle(order, rnd);
            runs.add(new RunSpec("ver-" + versionNo, coverage, evaluated, failures, now, states, order));
        }
        return runs;
    }

    // ---- independent model (section 5.9 and the numbered rules of the class javadoc) ------------------------------

    private record Key(String uid, List<String> path, Set<String> pairs) {
        static Key of(FindingIdentity i) {
            return new Key(i.ruleUid(), List.copyOf(i.inlineParentPath()), Set.copyOf(i.violatedPairs()));
        }

        static Key of(RuleDef d, Set<String> pairs) {
            return new Key(d.uid(), d.path(), pairs);
        }

        String label() {
            return uid + (path.isEmpty() ? "" : " under " + path) + " pairs " + new TreeSet<>(pairs);
        }
    }

    private record PairKey(String uid, String pair) {}

    /** The comparable shape of one finding of a result: model side and production side build the same record. */
    private record Shape(
            Transition transition,
            Status status,
            Key key,
            Instant first,
            Instant last,
            Instant firstAnyVersion,
            Map<String, Instant> pairDates,
            String version,
            Set<String> flags,
            String outcome,
            String reason,
            ResolutionReason resolutionReason,
            Instant resolvedAt,
            String resolvedFrom,
            String resolvedIn,
            Key supersededBy) {}

    private static Shape shapeOf(Finding f) {
        return new Shape(f.transition(), f.status(), Key.of(f.identity()), f.firstObservedAt(),
                f.lastObservedAt(), f.firstObservedAnyVersion(), f.pairFirstObserved(), f.versionId(),
                Set.copyOf(f.flags()), f.outcome(), f.reason(), f.resolutionReason(), f.resolvedAt(),
                f.resolvedFromVersionId(), f.resolvedInVersionId(),
                f.supersededBy() == null ? null : Key.of(f.supersededBy()));
    }

    private record ModelFinding(Key key, Instant first, Instant last, String version, Set<String> flags, String outcome) {}

    private static final class Model {
        final List<ModelFinding> open = new ArrayList<>();
        /** Earliest observation per (rule uid, pair) over all history, resolved findings included. */
        final Map<PairKey, Instant> pairDate = new HashMap<>();

        List<Shape> step(RunSpec spec) {
            boolean complete = spec.complete();
            List<Shape> out = new ArrayList<>();
            List<ModelFinding> next = new ArrayList<>();
            Set<Key> priorKeys = new HashSet<>();
            for (ModelFinding f : open) priorKeys.add(f.key());

            for (ModelFinding f : open) {
                RuleState st = stateOf(spec, f.key());
                boolean exact = st.kind() == Kind.VIOLATION && st.pairs().equals(f.key().pairs());
                boolean undecided = st.kind() == Kind.NOT_EVALUABLE || st.kind() == Kind.UNKNOWN
                        || st.kind() == Kind.UNKNOWN_STRING;
                if (exact) {
                    // (1) exact identity reproduces, also in an incomplete run; flags replaced by the run's flags.
                    Set<String> flags = st.denyFlag() ? Set.of(FLAG_DENY) : Set.of();
                    ModelFinding g = new ModelFinding(f.key(), f.first(), spec.now(), spec.version(), flags, "VIOLATION");
                    next.add(g);
                    out.add(shape(Transition.REPRODUCED, g, null, null, null, null));
                } else if (undecided) {
                    // (2) stays open, flag BECAME_UNDECIDED, lastObservedAt and version unchanged.
                    Set<String> flags = new LinkedHashSet<>(f.flags());
                    flags.add(ZoneMatrixFindingLifecycle.FLAG_BECAME_UNDECIDED);
                    String outcome = st.kind() == Kind.NOT_EVALUABLE ? "NOT_EVALUABLE" : "UNKNOWN";
                    ModelFinding g = new ModelFinding(f.key(), f.first(), f.last(), f.version(), flags, outcome);
                    next.add(g);
                    out.add(shape(Transition.BECAME_UNDECIDED, g, "reason-" + st.outcome(), null, null, null));
                } else if (!complete) {
                    // (3) not complete: carried over unchanged, never resolved.
                    next.add(f);
                    out.add(shape(Transition.STILL_OPEN_NOT_COLLECTED, f, null, null, null, null));
                } else if (st.kind() == Kind.VIOLATION || st.kind() == Kind.COMPLIANT) {
                    // (4) decided and not this exact set: resolved; version differs -> matrix version changed.
                    ResolutionReason reason = f.version().equals(spec.version())
                            ? ResolutionReason.RULE_CHANGED
                            : ResolutionReason.MATRIX_VERSION_CHANGED;
                    Key sup = st.kind() == Kind.VIOLATION ? Key.of(ruleOf(f.key()), st.pairs()) : null;
                    out.add(shape(Transition.RESOLVED, f, null, reason, spec, sup));
                } else {
                    // (5) absent or NOT_APPLICABLE in a complete run: removed or disabled.
                    out.add(shape(Transition.RESOLVED, f, null, ResolutionReason.RULE_REMOVED_OR_DISABLED, spec, null));
                }
            }

            // (6) a violation no open finding matches exactly is NEW, dated now; pair dates come from the history.
            for (int i = 0; i < POOL.size(); i++) {
                RuleState st = spec.states().get(i);
                if (st.kind() != Kind.VIOLATION) continue;
                Key k = Key.of(POOL.get(i), st.pairs());
                if (priorKeys.contains(k)) continue;
                for (String p : k.pairs()) pairDate.putIfAbsent(new PairKey(k.uid(), p), spec.now());
                Set<String> flags = st.denyFlag() ? Set.of(FLAG_DENY) : Set.of();
                ModelFinding g = new ModelFinding(k, spec.now(), spec.now(), spec.version(), flags, "VIOLATION");
                next.add(g);
                out.add(shape(Transition.NEW, g, null, null, null, null));
            }
            open.clear();
            open.addAll(next);
            return out;
        }

        private Shape shape(
                Transition t, ModelFinding f, String reason, ResolutionReason rr, RunSpec resolvedBy, Key superseded) {
            Map<String, Instant> dates = new LinkedHashMap<>();
            Instant any = f.first();
            for (String p : f.key().pairs()) {
                Instant d = pairDate.get(new PairKey(f.key().uid(), p));
                dates.put(p, d);
                if (d.isBefore(any)) any = d;
            }
            boolean resolved = t == Transition.RESOLVED;
            return new Shape(t, resolved ? Status.RESOLVED : Status.OPEN, f.key(), f.first(), f.last(), any, dates,
                    f.version(), f.flags(), f.outcome(), reason, rr, resolved ? resolvedBy.now() : null,
                    resolved ? f.version() : null, resolved ? resolvedBy.version() : null, superseded);
        }

        private static RuleState stateOf(RunSpec spec, Key k) {
            return spec.states().get(indexOf(k));
        }

        private static RuleDef ruleOf(Key k) {
            return POOL.get(indexOf(k));
        }

        private static int indexOf(Key k) {
            for (int i = 0; i < POOL.size(); i++) {
                if (POOL.get(i).uid().equals(k.uid()) && POOL.get(i).path().equals(k.path())) return i;
            }
            throw new IllegalStateException("rule not in pool: " + k.label());
        }
    }

    // ---- the oracle -----------------------------------------------------------------------------------------------

    private record VersionChange(String version, Key key, Instant resolvedAt) {}

    private static final class Counts {
        final Map<String, Integer> byName = new LinkedHashMap<>();
        int sequencesWithPairSetChange;

        void add(String name) {
            byName.merge(name, 1, Integer::sum);
        }

        int get(String name) {
            return byName.getOrDefault(name, 0);
        }
    }

    @Test
    void sequencesAgreeWithIndependentModelAndInvariants() {
        Counts counts = new Counts();
        for (int s = 0; s < SEQUENCES; s++) {
            runSequence(SEED_BASE + s, counts);
        }
        String summary = counts.byName + ", sequencesWithPairSetChange=" + counts.sequencesWithPairSetChange;
        for (String t : List.of("NEW", "REPRODUCED", "BECAME_UNDECIDED", "STILL_OPEN_NOT_COLLECTED",
                "RESOLVED:RULE_CHANGED", "RESOLVED:RULE_REMOVED_OR_DISABLED", "RESOLVED:MATRIX_VERSION_CHANGED")) {
            assertTrue(counts.get(t) >= 20, "non-vacuity: " + t + " occurred only " + counts.get(t) + "; " + summary);
        }
        assertTrue(counts.sequencesWithPairSetChange >= 30, "non-vacuity: pair set grew or shrank in only "
                + counts.sequencesWithPairSetChange + " sequences; " + summary);
        for (String t : List.of("PAIR_SET_GREW", "PAIR_SET_SHRANK", "NOT_APPLICABLE_RESOLVED",
                "RETURNED_AFTER_RESOLUTION", "INCOMPLETE_RUN_WITH_OPEN_FINDING", "SHUFFLED_KNOWN_CHECKED")) {
            assertTrue(counts.get(t) >= 20, "non-vacuity: " + t + " occurred only " + counts.get(t) + "; " + summary);
        }
    }

    private static void runSequence(long seed, Counts counts) {
        List<RunSpec> runs = plan(seed);
        Model model = new Model();
        List<KnownFinding> store = new ArrayList<>();
        List<Finding> allFindings = new ArrayList<>();
        List<VersionChange> expectedVersionChanges = new ArrayList<>();

        Map<Key, Finding> prevOpen = new HashMap<>();
        Set<Key> everResolved = new HashSet<>();
        Map<Key, Instant> earliestFirstOfIdentity = new HashMap<>();
        Map<PairKey, Instant> emittedPairMin = new HashMap<>();
        boolean sequenceHadPairSetChange = false;

        for (int r = 0; r < runs.size(); r++) {
            RunSpec spec = runs.get(r);
            String ctx = "seed=" + seed + " run=" + r;
            EvaluationResult run = spec.toRun();
            Result result = ZoneMatrixFindingLifecycle.next(List.copyOf(store), run, spec.now());
            List<Shape> expected = model.step(spec);

            // two identical calls give equal results; the known list order is irrelevant.
            assertEquals(result, ZoneMatrixFindingLifecycle.next(List.copyOf(store), run, spec.now()),
                    ctx + ": two identical calls differ");
            List<KnownFinding> shuffled = new ArrayList<>(store);
            Collections.shuffle(shuffled, new Random(seed * 1_000_003L + r));
            Result viaShuffled = ZoneMatrixFindingLifecycle.next(shuffled, run, spec.now());
            assertEquals(new HashSet<>(result.findings()), new HashSet<>(viaShuffled.findings()),
                    ctx + ": result depends on the order of the known list");
            assertEquals(result.findings().size(), viaShuffled.findings().size(), ctx + ": shuffled result size");
            counts.add("SHUFFLED_KNOWN_CHECKED");

            assertEquals(POLICY, result.policyId(), ctx);
            assertEquals(spec.version(), result.versionId(), ctx);
            assertEquals(spec.complete(), result.resolutionAllowed(), ctx);

            // ---- production output equals the model, identity by identity ----
            Map<Key, Finding> actual = new LinkedHashMap<>();
            for (Finding f : result.findings()) {
                Key k = Key.of(f.identity());
                assertNull(actual.put(k, f), ctx + " rule=" + k.label() + ": identity emitted twice");
            }
            Map<Key, Shape> expectedByKey = new LinkedHashMap<>();
            for (Shape sh : expected) expectedByKey.put(sh.key(), sh);
            assertEquals(expectedByKey.keySet(), actual.keySet(),
                    ctx + ": set of identities differs from the model; missing/extra");
            for (Map.Entry<Key, Shape> e : expectedByKey.entrySet()) {
                assertEquals(e.getValue(), shapeOf(actual.get(e.getKey())),
                        ctx + " rule=" + e.getKey().label() + ": finding differs from the model");
            }

            // ---- invariants asserted on the production output alone ----
            Set<Key> openNow = new HashSet<>();
            for (Map.Entry<Key, Finding> e : actual.entrySet()) {
                Key k = e.getKey();
                Finding f = e.getValue();
                String fctx = ctx + " rule=" + k.label();
                counts.add(f.transition() == Transition.RESOLVED
                        ? "RESOLVED:" + f.resolutionReason()
                        : f.transition().name());
                if (!spec.complete()) {
                    assertNotEquals(Transition.RESOLVED, f.transition(), fctx + ": a run that is not complete resolved");
                    assertNull(f.resolutionReason(), fctx + ": resolution reason in a run that is not complete");
                }
                assertFalse(f.firstObservedAnyVersion().isAfter(f.firstObservedAt()), fctx + ": any-version date later");
                Instant earliestPair = f.firstObservedAt();
                for (Instant d : f.pairFirstObserved().values()) if (d.isBefore(earliestPair)) earliestPair = d;
                assertEquals(earliestPair, f.firstObservedAnyVersion(),
                        fctx + ": any-version date is not the earliest pair date");
                for (Map.Entry<String, Instant> pd : f.pairFirstObserved().entrySet()) {
                    PairKey pk = new PairKey(k.uid(), pd.getKey());
                    Instant seen = emittedPairMin.get(pk);
                    if (seen != null) {
                        assertFalse(pd.getValue().isAfter(seen), fctx + " pair=" + pd.getKey()
                                + ": pair date later than an earlier run's value");
                        assertFalse(f.firstObservedAnyVersion().isAfter(seen), fctx + " pair=" + pd.getKey()
                                + ": any-version date later than an earlier run's pair value");
                    }
                }
                Finding before = prevOpen.get(k);
                if (f.transition() == Transition.NEW) {
                    assertNull(before, fctx + ": NEW for an identity that was already open");
                    assertEquals(spec.now(), f.firstObservedAt(), fctx + ": NEW not dated now");
                    assertEquals(spec.now(), f.lastObservedAt(), fctx + ": NEW last not now");
                    if (everResolved.contains(k)) {
                        // a returning violation is a new finding that inherits only the any-version date (ZM-42).
                        counts.add("RETURNED_AFTER_RESOLUTION");
                        assertTrue(!f.firstObservedAnyVersion().isAfter(earliestFirstOfIdentity.get(k)),
                                fctx + ": returning violation lost the any-version date");
                    }
                } else {
                    assertTrue(before != null, fctx + ": " + f.transition() + " for an identity that was not open");
                    assertEquals(before.firstObservedAt(), f.firstObservedAt(), fctx + ": firstObservedAt changed");
                    assertFalse(f.firstObservedAt().isAfter(before.firstObservedAt()), fctx + ": firstObservedAt moved later");
                    if (f.transition() != Transition.REPRODUCED) {
                        assertEquals(before.lastObservedAt(), f.lastObservedAt(),
                                fctx + ": lastObservedAt changed on " + f.transition());
                    } else {
                        assertEquals(spec.now(), f.lastObservedAt(), fctx + ": REPRODUCED did not advance lastObservedAt");
                    }
                }
                if (f.status() == Status.OPEN) {
                    assertTrue(openNow.add(k), fctx + ": two open findings for one (rule key, pair set)");
                }
            }
            // every previously open finding is accounted for exactly once; resolved history is never emitted again.
            for (Key k : prevOpen.keySet()) {
                assertTrue(actual.containsKey(k), ctx + " rule=" + k.label() + ": an open finding vanished");
            }
            if (!spec.complete() && prevOpen.size() > 0) counts.add("INCOMPLETE_RUN_WITH_OPEN_FINDING");

            // pair set grew or shrank
            for (Finding f : result.findings()) {
                if (f.transition() == Transition.RESOLVED && f.supersededBy() != null) {
                    Set<String> was = Key.of(f.identity()).pairs();
                    Set<String> now = Key.of(f.supersededBy()).pairs();
                    assertNotEquals(was, now, ctx + ": superseded by the same pair set");
                    if (now.containsAll(was)) {
                        counts.add("PAIR_SET_GREW");
                        sequenceHadPairSetChange = true;
                    } else if (was.containsAll(now)) {
                        counts.add("PAIR_SET_SHRANK");
                        sequenceHadPairSetChange = true;
                    }
                    assertTrue(actual.containsKey(Key.of(f.supersededBy())), ctx + ": supersededBy names no emitted finding");
                }
                if (f.transition() == Transition.RESOLVED
                        && stateOfRun(spec, Key.of(f.identity())).kind() == Kind.NOT_APPLICABLE) {
                    counts.add("NOT_APPLICABLE_RESOLVED");
                }
            }

            // ---- resolvedByVersionChange: per run and over the sequence ----
            List<VersionChange> expectedNow = new ArrayList<>();
            for (Shape sh : expected) {
                if (sh.resolutionReason() == ResolutionReason.MATRIX_VERSION_CHANGED) {
                    expectedNow.add(new VersionChange(sh.resolvedIn(), sh.key(), sh.resolvedAt()));
                }
            }
            expectedVersionChanges.addAll(expectedNow);
            assertEquals(multiset(expectedNow), multiset(flatten(result.resolvedByVersionChange())),
                    ctx + ": resolvedByVersionChange of the run");
            for (Map.Entry<String, List<Finding>> g : result.resolvedByVersionChange().entrySet()) {
                for (Finding f : g.getValue()) {
                    assertEquals(g.getKey(), f.resolvedInVersionId(), ctx + ": listed under the wrong version");
                }
            }
            allFindings.addAll(result.findings());

            // ---- feed run N into run N+1 as production does ----
            List<KnownFinding> nextStore = new ArrayList<>();
            for (KnownFinding k : store) if (k.status() == Status.RESOLVED) nextStore.add(k);
            for (Finding f : result.findings()) nextStore.add(f.toKnown());
            store = nextStore;

            prevOpen = new HashMap<>();
            for (Finding f : result.findings()) {
                Key k = Key.of(f.identity());
                earliestFirstOfIdentity.merge(k, f.firstObservedAt(), (a, b) -> a.isBefore(b) ? a : b);
                for (Map.Entry<String, Instant> pd : f.pairFirstObserved().entrySet()) {
                    emittedPairMin.merge(new PairKey(k.uid(), pd.getKey()), pd.getValue(), (a, b) -> a.isBefore(b) ? a : b);
                }
                if (f.status() == Status.OPEN) prevOpen.put(k, f);
                else everResolved.add(k);
            }
        }

        // over the whole sequence: each version-change resolution listed exactly once, under its version.
        List<VersionChange> listed = flatten(ZoneMatrixFindingLifecycle.resolvedByVersionChange(allFindings));
        assertEquals(multiset(expectedVersionChanges), multiset(listed), "seed=" + seed + ": resolvedByVersionChange over the sequence");
        for (Finding f : allFindings) {
            if (f.resolutionReason() != ResolutionReason.MATRIX_VERSION_CHANGED) {
                assertFalse(listed.stream().anyMatch(v -> v.key().equals(Key.of(f.identity()))
                                && f.transition() == Transition.RESOLVED && v.resolvedAt().equals(f.resolvedAt())
                                && f.resolutionReason() != null),
                        "seed=" + seed + " rule=" + Key.of(f.identity()).label()
                                + ": resolved for another reason but listed as version change");
            }
        }
        if (sequenceHadPairSetChange) counts.sequencesWithPairSetChange++;
    }

    private static RuleState stateOfRun(RunSpec spec, Key k) {
        return Model.stateOf(spec, k);
    }

    private static List<VersionChange> flatten(Map<String, List<Finding>> grouped) {
        List<VersionChange> out = new ArrayList<>();
        for (Map.Entry<String, List<Finding>> g : grouped.entrySet()) {
            for (Finding f : g.getValue()) out.add(new VersionChange(g.getKey(), Key.of(f.identity()), f.resolvedAt()));
        }
        return out;
    }

    private static Map<VersionChange, Long> multiset(List<VersionChange> list) {
        return list.stream().collect(Collectors.groupingBy(v -> v, Collectors.counting()));
    }

    // ---- focused regression cases ---------------------------------------------------------------------------------

    /**
     * Class javadoc item 5 and contract 5.2 (NOT_APPLICABLE = counted deny-type, disabled, out-of-rulebase, ended
     * schedule): a rule reported NOT_APPLICABLE in a complete run is resolved as removed or disabled, also when the
     * matrix version changed (it is then not a "matrix version changed" resolution, ZM-36).
     */
    @Test
    void notApplicableRuleInCompleteRunResolvesAsRemovedOrDisabled() {
        for (String runVersion : List.of("ver-1", "ver-2")) {
            KnownFinding k = open(id(UID_A, PAIRS.get(0)), T0, T0, T0, "ver-1");
            EvaluationResult run = run(runVersion, "COMPLETE", true, 0,
                    List.of(eval(id(UID_A), "NOT_APPLICABLE", Set.of())));
            Result r = ZoneMatrixFindingLifecycle.next(List.of(k), run, T0.plusSeconds(3600));
            assertEquals(1, r.findings().size());
            Finding f = r.findings().get(0);
            assertEquals(Transition.RESOLVED, f.transition(), runVersion);
            assertEquals(ResolutionReason.RULE_REMOVED_OR_DISABLED, f.resolutionReason(), runVersion);
            assertTrue(r.resolvedByVersionChange().isEmpty(), runVersion);
        }
    }

    /** NOT_APPLICABLE in a run that is not complete never resolves (ZM-34). */
    @Test
    void notApplicableRuleInIncompleteRunStaysOpen() {
        KnownFinding k = open(id(UID_A, PAIRS.get(0)), T0, T0, T0, "ver-1");
        EvaluationResult run = run("ver-1", "INCOMPLETE", true, 0, List.of(eval(id(UID_A), "NOT_APPLICABLE", Set.of())));
        Finding f = ZoneMatrixFindingLifecycle.next(List.of(k), run, T0.plusSeconds(3600)).findings().get(0);
        assertEquals(Transition.STILL_OPEN_NOT_COLLECTED, f.transition());
    }

    /** ZM-42 over a resolution and a return in a later version: new finding, inherited any-version date only. */
    @Test
    void returningViolationInheritsOnlyTheAnyVersionDate() {
        Instant t1 = T0.plusSeconds(86_400);
        Instant t2 = T0.plusSeconds(2 * 86_400);
        Result first = ZoneMatrixFindingLifecycle.next(List.of(),
                run("ver-1", "COMPLETE", true, 0, List.of(eval(id(UID_A, PAIRS.get(0)), "VIOLATION", Set.of()))), T0);
        Result gone = ZoneMatrixFindingLifecycle.next(List.of(first.findings().get(0).toKnown()),
                run("ver-2", "COMPLETE", true, 0, List.of()), t1);
        assertEquals(ResolutionReason.RULE_REMOVED_OR_DISABLED, gone.findings().get(0).resolutionReason());
        Result back = ZoneMatrixFindingLifecycle.next(List.of(gone.findings().get(0).toKnown()),
                run("ver-2", "COMPLETE", true, 0, List.of(eval(id(UID_A, PAIRS.get(0)), "VIOLATION", Set.of()))), t2);
        Finding f = back.findings().get(0);
        assertEquals(Transition.NEW, f.transition());
        assertEquals(t2, f.firstObservedAt());
        assertEquals(T0, f.firstObservedAnyVersion());
    }
}
