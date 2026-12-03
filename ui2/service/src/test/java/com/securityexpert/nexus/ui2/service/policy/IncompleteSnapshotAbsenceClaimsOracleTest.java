package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.HopNatEvaluator.Nat;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Binding;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Device;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Metamorphic oracle for the absence claims of every policy reader under a collection failure (backlog
 * asa_fortigate_policy_model, P1). AGENTS.md "UNKNOWN / fail-closed law": "Collection failure is not a known-bad state ...
 * A missing peer observation is not a failed peer ... prefer UNKNOWN / INSUFFICIENT_EVIDENCE / COLLECTION_FAILED". A rule the
 * device really has but the snapshot lost can make any <em>absence</em> answer wrong; a <em>presence</em> answer (a rule
 * shadowed by an earlier collected rule, a disabled rule) stays valid. Nobody had asked the same question of every reader
 * on the same snapshot, so this test takes a generated snapshot S, builds S' = S plus one injected
 * {@link CollectionFailure} (the real tokens {@code FGT_CONFIG_UNBALANCED}, {@code FGT_DEFAULTS_UNPROVEN},
 * {@code ASA_NAT_SECTION2_ORDER_UNPROVEN} and a layer-scoped timeout) and compares each reader before and after.
 *
 * <h3>Claim classes</h3>
 * {@code DEF} is a definite answer that is only true when every rule is in the snapshot: DENIED by the implicit deny or
 * ALLOWED by a first match (lookup, hop security), {@code NO_TRANSLATION} (hop NAT), {@code NOT_SHADOWED} and the ASA
 * "ACL has no access-group binding and no other use was found" finding (hygiene), {@code NOT_SEEN} and a resolved member
 * status (rule object usage), "nothing to propose" and "nothing evaluated" (union cover, partial shadow, merge, reorder,
 * the two proposals) and a complete report (insights). {@code PRES} is a presence claim (a covering rule, a shadowed or
 * disabled finding, a used member). {@code UNK} is UNKNOWN with a named reason.
 *
 * <h3>Properties per reader</h3>
 * (1) no {@code DEF} claim on S'; the definite negative on S is allowed. (2) A {@code PRES} claim on S' exists on S and is
 * equal to it: never a new one, never one that contradicts S. (3) An {@code UNK} on S' carries a reason of the reader's
 * closed set (no cell value, no object name). (4) Stability: S' twice gives the same claims, and two injected failures in
 * either order give the same claims. A non-vacuity floor per reader asserts that S gave a definite negative often enough for
 * the property to mean something.
 *
 * <h3>Left out on purpose</h3>
 * The Zone matrix control row (ZM-7, coverage INCOMPLETE and never "no violations") needs a published matrix and is pinned by
 * {@code ZoneMatrixAcceptanceCriteriaTest#zm7_collectionFailureGivesIncompleteCoverageAndNeverZero} and
 * {@code ZoneMatrixEvaluatorTest#zm7_zm26_headlineNeverShowsZeroWhenUndecidedOrIncompleteOrNotEvaluated}; it is not repeated
 * here. A0-FG-11 / A0-FG-19 (NOT MODELLED) and the ASA/FortiGate Zone matrix amendment are untouched. The advisory failures
 * ({@code POLICY_HITS_UNAVAILABLE}, {@code POLICY_DB_INVENTORY_WRITE_FAILED}) leave every rule collected and are not injected.
 * Automated validation only; synthetic fixtures (documentation addresses), no real-environment claim.
 */
class IncompleteSnapshotAbsenceClaimsOracleTest {
    static final long[] SEEDS = {20261129L, 7L};
    static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    static final int TABLES = 50, SYNTHETIC = 70, ACL_SNAPSHOTS = 50, ROU_CASES = 40, NAT_CASES = 150;
    static final Device DEVICE = new Device("dev-1", "", null);

    static final String DEF = "DEF", PRES = "PRES", UNK = "UNK";
    /** One claim of a reader about one subject: its class, the detail that identifies a presence claim and, for UNK, the reason. */
    record Claim(String cls, String detail, String reason) {
        static Claim def(String detail) { return new Claim(DEF, detail, null); }
        static Claim pres(String detail) { return new Claim(PRES, detail, null); }
        static Claim unk(String reason) { return new Claim(UNK, null, reason); }
    }

    static final class Stats {
        final String name; final Map<String, Integer> counts = new TreeMap<>();
        Stats(String name) { this.name = name; }
        void add(String key) { counts.merge(key, 1, Integer::sum); }
        int get(String key) { return counts.getOrDefault(key, 0); }
        void floor(String key, int min) { assertTrue(get(key) >= min, name + ": non-vacuity floor '" + key + "' " + get(key) + " < " + min + " in " + counts); }
        void print() { System.out.println("IncompleteSnapshotAbsenceClaimsOracleTest " + name + " " + counts); }
    }

    // ---- failure injection ----------------------------------------------------------------------------------------

    /** The real tokens and a layer-scoped one; each carries a fixed token and a fixed layer label, never configuration text. */
    static List<CollectionFailure> tokens(PolicySnapshot snapshot) {
        String id = snapshot.metadata().id();
        return List.of(
            new CollectionFailure(id, "FGT_CONFIG_UNBALANCED", "config-structure", 0),
            new CollectionFailure(id, "FGT_DEFAULTS_UNPROVEN", "7.4", 0),
            new CollectionFailure(PolicySnapshot.ref(id, "nat", "2"), "ASA_NAT_SECTION2_ORDER_UNPROVEN", "ASA NAT section 2", 0),
            new CollectionFailure("layer-1", "LAYER_TIMEOUT", "LAYER-ALPHA", 0));
    }
    static PolicySnapshot inject(PolicySnapshot base, List<CollectionFailure> extra) {
        List<CollectionFailure> all = new ArrayList<>(base.failures()); all.addAll(extra);
        return new PolicySnapshot(base.metadata(), base.sections(), base.objects(), all);
    }
    static PolicySnapshot withoutFailures(PolicySnapshot base) { return new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of()); }

    /** The metamorphic comparison of one reader on S and S'. {@code closed} is the reader's closed set of UNKNOWN reasons, or null to skip the check. */
    static void compare(Stats st, String reader, String where, PolicySnapshot base, int variant, Function<PolicySnapshot, Map<String, Claim>> read, Set<String> closed) {
        var tokens = tokens(base);
        var a = tokens.get(variant % 4); var b = tokens.get((variant + 1) % 4);
        Map<String, Claim> s = read.apply(base);
        assertEquals(s, read.apply(base), reader + " S is not repeat-stable " + where);
        Map<String, Claim> sp = read.apply(inject(base, List.of(a)));
        assertEquals(sp, read.apply(inject(base, List.of(a))), reader + " S' is not repeat-stable " + where);
        assertEquals(read.apply(inject(base, List.of(a, b))), read.apply(inject(base, List.of(b, a))), reader + " the order of two injected failures changes the answer " + where);
        st.add("cases");
        for (var e : sp.entrySet()) {
            Claim after = e.getValue(), before = s.get(e.getKey());
            String at = reader + " " + e.getKey() + " S=" + before + " S'=" + after + " token " + a.reason() + " " + where;
            assertNotNull(before, "a claim that S does not make: " + at);
            assertNotEquals(DEF, after.cls(), "a definite answer survives a collection failure: " + at);
            if (after.cls().equals(PRES)) assertEquals(before, after, "a presence claim must be one S makes, unchanged: " + at);
            if (after.cls().equals(UNK) && closed != null) assertTrue(closed.contains(after.reason()), "reason outside the closed set '" + after.reason() + "': " + at);
            if (before.cls().equals(DEF)) { st.add("S-definite"); if (after.cls().equals(UNK)) st.add("definite->unknown"); }
            if (before.cls().equals(PRES) && after.cls().equals(PRES)) st.add("presence-kept");
        }
        for (var e : s.entrySet()) if (!sp.containsKey(e.getKey()) && e.getValue().cls().equals(DEF)) st.add("definite-dropped");
        assertTrue(sp.keySet().stream().allMatch(s::containsKey), reader + " S' answers about a subject S does not " + where);
    }

    // ---- hygiene (every vendor) -----------------------------------------------------------------------------------

    static final Set<String> FINDING_REASONS = PolicyHygiene.REASONS;
    static Map<String, Claim> hygiene(PolicySnapshot snapshot) {
        var result = PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK);
        Map<String, Claim> out = new TreeMap<>();
        for (Section section : snapshot.sections()) for (Rule rule : section.rules()) {
            var a = result.rules().get(rule.id());
            if (a == null) continue;
            switch (a.shadowStatus()) {
                case "NOT_SHADOWED" -> { assertNull(a.shadowReason()); out.put("shadow:" + rule.id(), Claim.def("NOT_SHADOWED")); }
                case "REDUNDANT", "CONFLICT" -> out.put("shadow:" + rule.id(), Claim.pres(a.shadowStatus() + ":" + a.coveringRuleId()));
                case "UNKNOWN" -> out.put("shadow:" + rule.id(), Claim.unk(a.shadowReason()));
                default -> fail("status " + a.shadowStatus());
            }
            for (var f : a.findings()) {
                boolean fixed = PolicyHygiene.EVIDENCE.contains(f.evidence())
                    || PolicyHygiene.REASONS.stream().anyMatch(reason -> f.evidence().equals("Shadowing: " + reason + "."));
                assertTrue(fixed, "finding evidence outside the fixed vocabulary: " + f.findingClass());
                // The ASA "no access-group binding" finding is an absence claim: no parsed feature uses the list.
                if (f.evidence().equals(PolicyHygiene.ASA_ACL_NOT_REFERENCED)) out.put("acl:" + rule.id(), Claim.def("unused"));
                else if (Set.of("shadowed", "conflict", "disabled").contains(f.findingClass()))
                    out.put("finding:" + rule.id() + ":" + f.findingClass() + ":" + f.evidence(), Claim.pres(f.severity()));
            }
            if (List.of("none").equals(rule.extras().get("asa-acl-use")) && !out.containsKey("acl:" + rule.id())) out.put("acl:" + rule.id(), Claim.unk(a.shadowReason()));
        }
        return out;
    }

    // ---- lookup and hop security (ASA, FortiGate) -----------------------------------------------------------------

    static final String[] SERVICES = {"tcp/80", "tcp/443", "udp/22", "tcp/22"};
    static Map<String, Claim> lookup(PolicySnapshot snapshot, String in, String out) {
        Map<String, Claim> claims = new TreeMap<>();
        var prepared = PolicyLookup.prepare(snapshot, 250_000, ExpirySkip.NONE);
        for (int i = 0; i < SERVICES.length; i++) {
            Map<String, Object> body = prepared.evaluate(new PolicyLookup.Query("192.0.2." + (1 + i), "192.0.2." + (3 + 2 * i), SERVICES[i], in, out, null, null)).body();
            String verdict = (String) body.get("verdict");
            claims.put("lookup:" + i, verdict.equals("UNKNOWN") ? Claim.unk((String) body.get("lookupReason")) : Claim.def(verdict));
        }
        return claims;
    }
    static Map<String, Claim> hopSecurity(PolicySnapshot snapshot, String in, String out) {
        Map<String, Claim> claims = new TreeMap<>();
        var target = snapshot.metadata().targets().get(0);
        var prepared = HopPolicyEvaluator.prepare(snapshot, new Device(target.deviceId(), target.context(), null), Binding.NONE,
            HopPolicyEvaluator.DEFAULT_WORK, ExpirySkip.NONE, null);
        for (int i = 0; i < SERVICES.length; i++) {
            String[] service = SERVICES[i].split("/");
            var verdict = prepared.security(new Tuple("192.0.2." + (1 + i), "192.0.2." + (3 + 2 * i), service[0], Integer.parseInt(service[1])), in, out);
            claims.put("hop:" + i, verdict.verdict().equals("UNKNOWN") ? Claim.unk(verdict.reason()) : Claim.def(verdict.verdict()));
        }
        return claims;
    }
    /** Every closed reason word of the hop evaluator (its public String constants); a bare UNKNOWN or a free text is not among them. */
    static final Set<String> HOP_REASONS = new HashSet<>();
    static {
        for (var field : HopPolicyEvaluator.class.getFields()) {
            if (field.getType() != String.class || !java.lang.reflect.Modifier.isStatic(field.getModifiers())) continue;
            try { HOP_REASONS.add((String) field.get(null)); } catch (IllegalAccessException e) { throw new IllegalStateException(e); }
        }
    }

    // ---- the vendors' generated snapshots -------------------------------------------------------------------------

    static PolicySnapshot generated(boolean fgt, long seed) {
        var random = new Random(seed);
        var rules = AsaFortiGateHygieneShadowOracleTest.table(random, fgt);
        return fgt ? AsaFortiGateHygieneShadowOracleTest.fgtSnapshot(rules, random) : AsaFortiGateHygieneShadowOracleTest.asaSnapshot(rules, random);
    }

    /** An ASA configuration with several lists, some bound by access-group and some referenced by nothing parsed (use "none"). */
    static PolicySnapshot aclUse(long seed) {
        var random = new Random(seed);
        String[] interfaces = {"outside", "inside", "dmz", "dmz2"};
        StringBuilder lists = new StringBuilder(), bindings = new StringBuilder();
        int count = 2 + random.nextInt(4), bound = 0;
        for (int i = 0; i < count; i++) {
            lists.append("access-list ACL-").append(i).append(random.nextBoolean() ? " extended permit ip any any\n" : " extended deny tcp any any eq 22\n");
            if (random.nextInt(100) < 55 && bound < interfaces.length) bindings.append("access-group ACL-").append(i).append(" in interface ").append(interfaces[bound++]).append('\n');
        }
        return AsaPolicyEvaluationTest.asa(lists.toString() + bindings);
    }

    @Test void hygieneNeverKeepsAnAbsenceClaimOnAnIncompleteAsaOrFortiGateSnapshot() {
        var st = new Stats("hygiene ASA/FGT");
        for (long seed : SEEDS) for (int t = 0; t < TABLES; t++) for (boolean fgt : new boolean[] {false, true}) {
            var snapshot = generated(fgt, seed * 1000 + t + (fgt ? 500_000 : 0));
            assertTrue(snapshot.failures().isEmpty());
            compare(st, "hygiene", (fgt ? "FGT" : "ASA") + " seed " + seed + " table " + t, snapshot, t, IncompleteSnapshotAbsenceClaimsOracleTest::hygiene, FINDING_REASONS);
        }
        st.print();
        st.floor("S-definite", 500); st.floor("definite->unknown", 500); st.floor("presence-kept", 100);
    }

    @Test void theAsaUnusedAclFindingIsAnAbsenceClaimAndNeverSurvivesAFailure() {
        var st = new Stats("hygiene ASA acl-use");
        for (long seed : SEEDS) for (int t = 0; t < ACL_SNAPSHOTS; t++) {
            var snapshot = aclUse(seed * 1000 + t);
            assertTrue(snapshot.failures().isEmpty());
            compare(st, "acl-use", "seed " + seed + " " + t, snapshot, t, IncompleteSnapshotAbsenceClaimsOracleTest::hygiene, FINDING_REASONS);
            for (var e : hygiene(snapshot).entrySet()) if (e.getKey().startsWith("acl:") && e.getValue().cls().equals(DEF)) st.add("S-unused-acl");
        }
        st.print();
        st.floor("S-unused-acl", 60); st.floor("S-definite", 60);
    }

    @Test void lookupAndHopSecurityAnswerUnknownOnAnIncompleteAsaOrFortiGateSnapshot() {
        var st = new Stats("lookup + hop security");
        for (long seed : SEEDS) for (int t = 0; t < TABLES; t++) for (boolean fgt : new boolean[] {false, true}) {
            var snapshot = generated(fgt, seed * 1000 + t + (fgt ? 500_000 : 0));
            String in = fgt ? "port1" : "outside", out = fgt ? "port2" : "inside", where = (fgt ? "FGT" : "ASA") + " seed " + seed + " table " + t;
            compare(st, "lookup", where, snapshot, t, s -> lookup(s, in, out), PolicyLookup.REASONS);
            compare(st, "hop-security", where, snapshot, t, s -> hopSecurity(s, in, out), HOP_REASONS);
        }
        st.print();
        st.floor("S-definite", 600); st.floor("definite->unknown", 600);
    }

    // ---- hop NAT (ASA, FortiGate) ---------------------------------------------------------------------------------

    @Test void hopNatNeverKeepsNoTranslationOnAnIncompleteAsaOrFortiGateSnapshot() {
        var st = new Stats("hop NAT");
        for (long seed : SEEDS) for (int i = 0; i < NAT_CASES * 3; i++) {
            boolean asa = i % 2 == 0;
            var c = asa ? HopNatAsaFortiGateOracleTest.genAsa(seed, i) : HopNatAsaFortiGateOracleTest.genFgt(seed, i);
            var base = c.snapshot(null);
            Function<PolicySnapshot, Map<String, Claim>> read = s -> {
                Nat nat = HopNatAsaFortiGateOracleTest.run(c, s, HopNatAsaFortiGateOracleTest.BIG);
                assertTrue(nat.undecidableRules().stream().allMatch(row -> HopNatAsaFortiGateOracleTest.ROW_KEYS.containsAll(row.keySet())), "an undecidable row carries a field outside the closed set");
                return Map.of("nat", nat.status().equals(HopNatEvaluator.NO_TRANSLATION) ? Claim.def(nat.reason())
                    : nat.status().equals(HopNatEvaluator.UNKNOWN) ? Claim.unk(nat.reason()) : Claim.pres(nat.status() + nat.translated()));
            };
            compare(st, "hop-nat", c.describe(), base, i, read, Set.of(HopNatEvaluator.NAT_COLLECTION_INCOMPLETE));
        }
        st.print();
        st.floor("S-definite", 200); st.floor("definite->unknown", 200);
    }

    // ---- Check Point and Palo Alto: the shadow family -------------------------------------------------------------

    static PolicySnapshot synthetic(long seed, int size) { return withoutFailures(SyntheticPolicies.random(seed, size)); }

    @Test void hygieneOfCheckPointAndPaloAltoSnapshotsKeepsOnlyPresenceClaims() {
        var st = new Stats("hygiene CP/PAN");
        for (long seed : SEEDS) for (int t = 0; t < SYNTHETIC; t++) {
            var snapshot = synthetic(seed * 100 + t, 10 + t % 15);
            compare(st, "hygiene", "synthetic " + seed + "/" + t, snapshot, t, IncompleteSnapshotAbsenceClaimsOracleTest::hygiene, FINDING_REASONS);
        }
        st.print();
        st.floor("S-definite", 100); st.floor("definite->unknown", 100);
    }

    /** Union cover, partial shadow, merge, reorder: an incomplete snapshot evaluates nothing; "no candidate" is never a finding. */
    static Map<String, Claim> family(PolicySnapshot snapshot) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        var merge = PolicyMerge.analyze(snapshot);
        var reorder = PolicyReorder.analyze(snapshot, partial);
        Map<String, Claim> out = new TreeMap<>();
        out.put("union", answer(union.evaluated(), union.rules().size(), union.notEvaluable()));
        out.put("partial", answer(partial.evaluated(), partial.rules().size(), partial.notEvaluable()));
        out.put("merge", answer(merge.evaluated(), merge.pairs().size(), merge.notEvaluable()));
        out.put("reorder", answer(reorder.evaluated(), reorder.moves().size(), reorder.notEvaluable()));
        var proposal = PolicyProposal.allOfferedMoves(snapshot);
        out.put("proposal", proposal.emptyReason() != null ? Claim.unk(proposal.emptyReason()) : Claim.def(proposal.packageVerdict() + proposal.steps().size()));
        var merges = PolicyProposalMerges.allOfferedMerges(proposal);
        out.put("proposal-merges", merges.emptyReason() != null ? Claim.unk(merges.emptyReason()) : Claim.def(merges.steps().size() + "/" + merges.accepted()));
        var insights = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90);
        out.put("insights-complete", insights.complete() ? Claim.def("complete") : Claim.unk("incomplete"));
        for (var insight : insights.insights()) {
            boolean shadow = Set.of("I1", "I2").contains(insight.type());
            if (shadow && insight.grade().equals(PolicyInsights.NOT_EVALUABLE)) out.put("insight:" + insight.id(), Claim.unk(insight.evidence().isEmpty() ? "none" : insight.evidence().get(0)));
            else out.put("insight:" + insight.id(), Claim.pres(insight.type() + insight.grade() + insight.rules().size()));
        }
        return out;
    }
    /** A reader that evaluated nothing and found nothing says UNKNOWN with its reason; one that evaluated something made a definite claim. */
    private static Claim answer(int evaluated, int entries, Map<String, Integer> notEvaluable) {
        if (evaluated == 0 && entries == 0 && !notEvaluable.isEmpty()) return Claim.unk(String.join(",", notEvaluable.keySet()));
        if (evaluated == 0 && entries == 0) return Claim.unk("no subject");
        return Claim.def(evaluated + "/" + entries);
    }
    static final Set<String> FAMILY_REASONS = new HashSet<>(PolicyUnionCover.NOT_EVALUABLE_REASONS);
    static { FAMILY_REASONS.addAll(List.of("no subject", "incomplete", PolicyInsights.SHADOW_INCOMPLETE)); }

    @Test void unionPartialMergeReorderProposalsAndInsightsSayNothingEvaluatedOnAnIncompleteSnapshot() {
        var st = new Stats("shadow family");
        for (long seed : SEEDS) for (int t = 0; t < SYNTHETIC; t++) {
            var snapshot = synthetic(seed * 100 + t, 10 + t % 15);
            compare(st, "family", "synthetic " + seed + "/" + t, snapshot, t, IncompleteSnapshotAbsenceClaimsOracleTest::family, null);
            for (var claim : family(inject(snapshot, List.of(tokens(snapshot).get(t % 4)))).entrySet()) {
                if (claim.getValue().cls().equals(UNK)) for (String reason : claim.getValue().reason().split(","))
                    assertTrue(FAMILY_REASONS.contains(reason), "reason outside the closed set: " + claim.getKey() + " " + claim.getValue());
            }
        }
        st.print();
        st.floor("S-definite", 250); st.floor("definite->unknown", 250);
    }

    // ---- Rule object usage (control row, ROU-4) -------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    @Test void ruleObjectUsageNeverReadsNotSeenOnAnIncompleteSnapshot() throws Exception {
        var st = new Stats("rule object usage");
        for (long seed : SEEDS) for (int t = 0; t < ROU_CASES; t++) {
            var complete = RuleObjectUsageOracleTest.generate(seed + t, true);
            var incomplete = RuleObjectUsageOracleTest.generate(seed + t, true);
            incomplete.failures = List.of(tokens(incomplete.snapshot()).get(t % 4));
            String where = "seed " + (seed + t);
            // One-rule mode: per member USED / NOT_SEEN / NOT_AUDITABLE / UNKNOWN.
            Map<String, Object> before = complete.run(true), after = incomplete.run(true), again = incomplete.run(true);
            assertEquals(after, again, "stable " + where);
            var usageBefore = RuleObjectUsageOracleTest.usageOf(before);
            var usageAfter = RuleObjectUsageOracleTest.usageOf(after);
            assertEquals(usageBefore.size(), usageAfter.size(), where);
            for (int k = 0; k < usageAfter.size(); k++) {
                var was = usageBefore.get(k); var now = usageAfter.get(k);
                st.add("one-rule members");
                if (was.get("state").equals("NOT_SEEN")) st.add("S-definite");
                assertNotEquals("NOT_SEEN", now.get("state"), "NOT_SEEN survives a collection failure: " + was + " -> " + now + " " + where);
                assertEquals("UNKNOWN", now.get("state"), where);
                assertEquals("snapshot collection incomplete", now.get("reason"), where);
            }
            // All-rules mode: a resolved member status is a definite statement about what the log did not touch.
            Map<String, Object> allBefore = complete.run(false), allAfter = incomplete.run(false);
            var rulesBefore = (List<Map<String, Object>>) allBefore.get("rules"); var rulesAfter = (List<Map<String, Object>>) allAfter.get("rules");
            assertEquals(rulesBefore.size(), rulesAfter.size(), where);
            for (int k = 0; k < rulesAfter.size(); k++) {
                var was = rulesBefore.get(k); var now = rulesAfter.get(k);
                if (!was.containsKey("memberStatus")) continue;
                st.add("all-rules rules");
                if (was.get("memberStatus").equals("RESOLVED")) st.add("S-resolved");
                assertEquals("UNKNOWN", now.get("memberStatus"), "a resolved member status survives a collection failure " + where);
                assertTrue(((List<?>) now.get("unseenMembers")).isEmpty(), "unseen members listed on an incomplete snapshot " + where);
            }
        }
        st.print();
        st.floor("S-definite", 30); st.floor("S-resolved", 30);
    }

    // ---- pinned, deliberate answers -------------------------------------------------------------------------------

    private static Rule withHits(Rule rule, HitCounts hits) {
        return new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), rule.enabled(), rule.source(), rule.destination(), rule.service(), rule.application(),
            rule.action(), rule.log(), rule.comment(), rule.extras(), hits);
    }

    /**
     * OBSERVED: a zero hit counter is the device's own measurement of that very rule, not an inference from the set of
     * collected rules, and the finding text itself says the counter window is unknown ("counter reset/window is unknown").
     * A lost rule cannot change what this rule's counter read, so the hygiene {@code unused} finding stays on an incomplete
     * snapshot. Contract row: Evidence laws "Collection success != semantic correctness" (a counter is evidence about a rule,
     * and the absence the finding states is "this rule was not hit", which no other rule can falsify); PO question: should
     * the finding carry an "incomplete snapshot" caveat?
     */
    @Test void OBSERVED_aHitCounterUnusedFindingIsPerRuleEvidenceAndStaysOnAnIncompleteSnapshot() {
        int checked = 0;
        for (long seed = 1; seed <= 60 && checked < 5; seed++) {
            var base = synthetic(seed, 14);
            if (!Set.of("CP", "PAN").contains(base.metadata().vendor())) continue;
            List<Section> sections = new ArrayList<>(); String target = null;
            for (Section section : base.sections()) {
                List<Rule> rules = new ArrayList<>(section.rules());
                if (target == null && !PolicySnapshot.outsideSecurityEvaluation(base.metadata(), section) && !rules.isEmpty() && !Boolean.FALSE.equals(rules.get(0).enabled())) {
                    target = rules.get(0).id();
                    rules.set(0, withHits(rules.get(0), new HitCounts(0L, null, null, "management", "2026-11-01T00:00:00Z", null, List.of())));
                }
                sections.add(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules));
            }
            if (target == null) continue;
            var withHits = new PolicySnapshot(base.metadata(), sections, base.objects(), List.of());
            boolean before = hasUnused(withHits, target), after = hasUnused(inject(withHits, List.of(tokens(withHits).get(3))), target);
            if (!before) continue;
            checked++;
            assertTrue(after, "the per-rule zero-hit finding is kept (OBSERVED) on seed " + seed);
        }
        assertTrue(checked >= 3, "non-vacuity: " + checked);
    }
    private static boolean hasUnused(PolicySnapshot snapshot, String ruleId) {
        var a = PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK).rules().get(ruleId);
        return a != null && a.findings().stream().anyMatch(f -> f.findingClass().equals("unused") && PolicyHygiene.HIT_EVIDENCE.contains(f.evidence()));
    }

    /**
     * OBSERVED: a Check Point I1/I2 (REDUNDANT/CONFLICT) insight keeps grade PROVEN on a snapshot with a collection failure,
     * unchanged from the complete one, because the covering rule is itself a collected rule (a presence claim); only a Palo
     * Alto package is downgraded to NOT_EVALUABLE ({@link PolicyInsights#SHADOW_INCOMPLETE}). The class comment places the "no
     * PROVEN I1/I2" bullet under the Palo Alto phase, so this is the documented split; PO question: should Check Point be
     * downgraded as well, as hygiene's own caveat for "which of two earlier rules covers" would suggest?
     */
    @Test void OBSERVED_checkPointShadowInsightsKeepProvenAndPaloAltoOnesAreDowngraded() {
        int cp = 0, pan = 0;
        for (long seed = 1; seed <= 200 && (cp < 3 || pan < 3); seed++) {
            var base = synthetic(seed, 20);
            String vendor = base.metadata().vendor();
            if (!Set.of("CP", "PAN").contains(vendor)) continue;
            var hygiene = PolicyHygiene.analyze(base, 90, NOW, PolicyHygiene.TOTAL_WORK);
            var failed = inject(base, List.of(tokens(base).get(3)));
            var before = PolicyInsights.analyze(base, hygiene, null, Map.of(), 90).insights().stream().filter(i -> Set.of("I1", "I2").contains(i.type())).toList();
            if (before.isEmpty()) continue;
            var after = PolicyInsights.analyze(failed, PolicyHygiene.analyze(failed, 90, NOW, PolicyHygiene.TOTAL_WORK), null, Map.of(), 90).insights().stream()
                .filter(i -> Set.of("I1", "I2").contains(i.type())).toList();
            assertEquals(before.size(), after.size());
            for (int k = 0; k < before.size(); k++) {
                assertEquals(PolicyInsights.PROVEN, before.get(k).grade());
                assertEquals(vendor.equals("CP") ? PolicyInsights.PROVEN : PolicyInsights.NOT_EVALUABLE, after.get(k).grade(), vendor + " seed " + seed);
            }
            if (vendor.equals("CP")) cp++; else pan++;
        }
        assertTrue(cp >= 3 && pan >= 3, "non-vacuity cp " + cp + " pan " + pan);
    }

    // ---- named permanent regressions (defects the oracle found, fixed towards UNKNOWN in the reader) -----------------

    private static PolicySnapshot failed(PolicySnapshot snapshot) { return inject(snapshot, List.of(tokens(snapshot).get(3))); }

    @Test void regression_hopNatOfAnAsaSnapshotWithAFailureIsUnknownNotNoTranslation() {
        var snapshot = AsaPolicyEvaluationTest.asa("access-list ACL-OUT extended permit ip any any\naccess-group ACL-OUT in interface outside\n");
        var tuple = new Tuple("192.0.2.5", "198.51.100.9", "tcp", 443);
        assertEquals(HopNatEvaluator.NO_TRANSLATION, HopNatEvaluator.evaluate(snapshot, DEVICE, Binding.NONE, tuple, "outside", "inside", "", 100_000).status());
        var nat = HopNatEvaluator.evaluate(failed(snapshot), DEVICE, Binding.NONE, tuple, "outside", "inside", "", 100_000);
        assertEquals(HopNatEvaluator.UNKNOWN, nat.status());
        assertEquals(HopNatEvaluator.NAT_COLLECTION_INCOMPLETE, nat.reason());
        assertNull(nat.translated());
        assertTrue(nat.undecidableRules().isEmpty() && nat.rules().isEmpty());
    }

    @Test void regression_hopNatOfAFortiGateSnapshotWithAFailureIsUnknownNotNoTranslation() {
        var snapshot = FortiGatePolicyEvaluationTest.fgt(FortiGatePolicyEvaluationTest.policy(1,
            FortiGatePolicyEvaluationTest.with("srcintf \"port1\"", "dstintf \"port2\"", "service \"ALL\"", "action accept")));
        var tuple = new Tuple("192.0.2.5", "198.51.100.9", "tcp", 443);
        assertEquals(HopNatEvaluator.NO_TRANSLATION, HopNatEvaluator.evaluate(snapshot, DEVICE, Binding.NONE, tuple, "port1", "port2", "", 100_000).status());
        var nat = HopNatEvaluator.evaluate(failed(snapshot), DEVICE, Binding.NONE, tuple, "port1", "port2", "", 100_000);
        assertEquals(HopNatEvaluator.UNKNOWN, nat.status());
        assertEquals(HopNatEvaluator.NAT_COLLECTION_INCOMPLETE, nat.reason());
    }

    @Test void regression_anAsaListWithNoUseIsNotReportedUnusedOnASnapshotWithAFailure() {
        var snapshot = AsaPolicyEvaluationTest.asa("access-list ACL-SPARE extended permit ip any any\n"
            + "access-list ACL-OUT extended permit ip any any\naccess-group ACL-OUT in interface outside\n");
        var complete = hygiene(snapshot);
        assertEquals(1, complete.entrySet().stream().filter(e -> e.getKey().startsWith("acl:") && e.getValue().cls().equals(DEF)).count(), complete.toString());
        for (var token : tokens(snapshot)) {
            var incomplete = hygiene(inject(snapshot, List.of(token)));
            assertTrue(incomplete.values().stream().noneMatch(c -> c.cls().equals(DEF)), token.reason() + " " + incomplete);
            var acl = incomplete.entrySet().stream().filter(e -> e.getKey().startsWith("acl:")).map(Map.Entry::getValue).toList();
            assertEquals(1, acl.size());
            assertEquals(Claim.unk("snapshot collection incomplete"), acl.get(0));
        }
    }
}
