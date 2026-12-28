package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.HopPaloAltoEvaluatorTest.allow;
import static com.securityexpert.nexus.ui2.service.policy.HopPaloAltoEvaluatorTest.panorama;
import static com.securityexpert.nexus.ui2.service.policy.HopPaloAltoEvaluatorTest.security;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * PO decision 2026-12-28 (docs/design/PO_DECISION_RECORD_2026_12_28_ALLOWED_EITHER_WAY.md): a Check Point layer or Palo
 * Alto rule list whose undecided earlier rules and certain match (or read layer end) all allow is ALLOWED, with no
 * deciding rule; and the work limit of the path analysis and the Policy lookup follows the policy's size.
 */
class PolicyLookupEitherWayTest {
    private static final String REASON = "every rule that could match allows";
    private static final PolicyLookup.Reading EITHER = PolicyLookup.Reading.EVERY_POSSIBLE_RULE;
    /** 203.0.113.8 is in "hit" and in neither "host" (192.0.2.8) nor "net" (192.0.2.0/24). */
    private static final PolicyLookup.Query QUERY = new PolicyLookup.Query("203.0.113.8", "198.51.100.8", "tcp/443", null, null, null, null);

    private enum Kind { HIT, MISS, UNDECIDED }

    private record R(Kind kind, String action, Layer child) {
        static R hit(String action) { return new R(Kind.HIT, action, null); }
        static R open(String action) { return new R(Kind.UNDECIDED, action, null); }
        static R miss(String action) { return new R(Kind.MISS, action, null); }
        static R enter(Kind kind, Layer child) { return new R(kind, "Apply Layer", child); }
    }

    /** {@code end}: the read end of the layer, "accept", "drop" or null (not read). */
    private record Layer(String end, List<R> rules) {
        static Layer of(String end, R... rules) { return new Layer(end, List.of(rules)); }
    }

    private static Map<String, PolicyObject> catalog() {
        var objects = objects();
        objects.put("hit", object("hit", "address", "ipv4-address: 203.0.113.8"));
        objects.put("dynamic", object("dynamic", "dynamic-object"));
        return objects;
    }

    private static Cell source(Kind kind, int variant) {
        return new Cell(switch (kind) {
            case HIT -> variant % 2 == 0 ? List.of("hit") : List.of("host", "hit");
            case MISS -> variant % 2 == 0 ? List.of("host") : List.of("host", "net");
            case UNDECIDED -> variant % 2 == 0 ? List.of("dynamic") : List.of("hit", "dynamic");
        }, false);
    }

    private static Rule withSource(Rule r, int number, Cell source) {
        return new Rule(r.id(), r.uuid(), number, r.name(), r.enabled(), source, r.destination(), r.service(), r.application(), r.action(),
            r.log(), r.comment(), r.extras());
    }

    /** A Check Point snapshot of ordered layers, each inline layer right after the section of its parent layer. */
    private static PolicySnapshot checkPoint(Layer... layers) {
        List<Section> sections = new ArrayList<>(); List<LayerEnd> ends = new ArrayList<>();
        int variant = 0;
        for (int l = 0; l < layers.length; l++) {
            List<Rule> rules = new ArrayList<>(); List<Section> children = new ArrayList<>();
            for (int i = 0; i < layers[l].rules().size(); i++) {
                R r = layers[l].rules().get(i); String id = "r" + l + "-" + i;
                rules.add(withSource(cpLayerRule(id, i + 1, "LAYER-" + l, r.action()), i + 1, source(r.kind(), variant++)));
                if (r.child() == null) continue;
                List<Rule> inner = new ArrayList<>();
                for (int j = 0; j < r.child().rules().size(); j++) {
                    R c = r.child().rules().get(j);
                    inner.add(withSource(cpLayerRule(id + "-" + j, j + 1, "INLINE-" + id, c.action()), j + 1, source(c.kind(), variant++)));
                }
                children.add(cpSection("c" + id, id, inner.toArray(Rule[]::new)));
                if (r.child().end() != null) ends.add(new LayerEnd("uid-c" + id, r.child().end(), List.of("c" + id)));
            }
            sections.add(cpSection("s" + l, null, rules.toArray(Rule[]::new)));
            sections.addAll(children);
            if (layers[l].end() != null) ends.add(new LayerEnd("uid-s" + l, layers[l].end(), List.of("s" + l)));
        }
        var base = snapshot(List.of(), catalog()); var m = base.metadata();
        var metadata = new Metadata(m.id(), m.sourceId(), m.sourceName(), "CP", m.containerId(), m.containerName(), m.name(), m.collectedAt(),
            m.artefactRef(), List.of(new Target("device-tango", "FW-TANGO-04", "", "IN_SYNC"))).withLayerEnds(ends);
        return new PolicySnapshot(metadata, sections, base.objects());
    }

    private static PolicySnapshot paloAlto(List<R> rules) {
        List<Rule> out = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            R r = rules.get(i);
            out.add(withSource(rule("r" + i, "any", "port", r.action(), true), i + 1, source(r.kind(), i)));
        }
        var base = snapshot(List.of(), catalog()); var m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), "PAN", m.containerId(), m.containerName(), m.name(),
            m.collectedAt(), m.artefactRef(), m.targets()), List.of(panSection("Shared", "pre-rulebase", out.toArray(Rule[]::new))), base.objects());
    }

    private static Map<String, Object> run(PolicySnapshot snapshot, PolicyLookup.Query query, PolicyLookup.Reading reading) {
        return PolicyLookup.prepare(snapshot, HopPolicyEvaluator.DEFAULT_WORK, ExpirySkip.NONE, null, Map.of(), reading).evaluate(query).body();
    }

    private static List<?> undecided(Map<String, Object> body) { return (List<?>) body.get("undecidableRules"); }

    private static void assertAllowedEitherWay(PolicySnapshot snapshot, int undecidedRules, String where) {
        var either = run(snapshot, QUERY, EITHER);
        assertEquals("ALLOWED", either.get("verdict"), where + " " + either);
        assertEquals(REASON, either.get("lookupReason"), where);
        assertNull(either.get("decidingRule"), where);
        assertEquals(undecidedRules, undecided(either).size(), where);
        // The offline analysis and the cutover assessment read the first proven match, as before.
        var first = run(snapshot, QUERY, PolicyLookup.Reading.FIRST_MATCH);
        assertEquals("UNKNOWN", first.get("verdict"), where);
        assertEquals(first, PolicyLookup.prepare(snapshot, HopPolicyEvaluator.DEFAULT_WORK, ExpirySkip.NONE).evaluate(QUERY).body(), where);
    }

    private static void assertUnknownAsBefore(PolicySnapshot snapshot, String where) {
        var either = run(snapshot, QUERY, EITHER);
        assertEquals("UNKNOWN", either.get("verdict"), where + " " + either);
        assertEquals(run(snapshot, QUERY, PolicyLookup.Reading.FIRST_MATCH), either, where);
    }

    @Test void undecidedAllowingRulesAndACertainMatchThatAllows() {
        assertAllowedEitherWay(checkPoint(Layer.of(null, R.open("Accept"), R.open("Accept"), R.miss("Drop"), R.hit("Accept"))), 2, "accept then accept");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Drop"), R.hit("Accept"))), "undecided drop");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Reject"), R.hit("Accept"))), "undecided reject");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Ask"), R.hit("Accept"))), "undecided ask action");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.enter(Kind.UNDECIDED, Layer.of("accept", R.hit("Accept"))), R.hit("Accept"))),
            "undecided inline layer");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Accept"), R.hit("Drop"))), "certain drop");
        assertUnknownAsBefore(paloAlto(List.of(R.open("deny"), R.hit("allow"))), "undecided deny, Palo Alto");
        assertUnknownAsBefore(paloAlto(List.of(R.open("allow"), R.miss("allow"))), "no certain match, Palo Alto");
        assertUnknownAsBefore(paloAlto(List.of(R.open("allow"), R.hit("deny"))), "certain deny, Palo Alto");
        assertAllowedEitherWay(paloAlto(List.of(R.open("allow"), R.hit("allow"))), 1, "Palo Alto");
    }

    @Test void theReadEndOfALayerCountsAsTheCertainMatch() {
        assertAllowedEitherWay(checkPoint(Layer.of("accept", R.open("Accept"), R.miss("Accept"))), 1, "end accepts");
        assertUnknownAsBefore(checkPoint(Layer.of("drop", R.open("Accept"), R.miss("Accept"))), "end drops");
        assertUnknownAsBefore(checkPoint(Layer.of(null, R.open("Accept"), R.miss("Accept"))), "end not read");
    }

    @Test void eachOrderedLayerIsJudgedOnItsOwnAndEveryOneMustAllow() {
        var open = Layer.of(null, R.open("Accept"), R.hit("Accept"));
        var plain = Layer.of(null, R.hit("Accept"));
        assertAllowedEitherWay(checkPoint(open, plain), 1, "first layer either way");
        assertAllowedEitherWay(checkPoint(plain, open), 1, "second layer either way");
        assertAllowedEitherWay(checkPoint(open, open), 2, "both layers either way");
        var denied = run(checkPoint(open, Layer.of(null, R.hit("Drop"))), QUERY, EITHER);
        assertEquals("DENIED", denied.get("verdict")); assertEquals("r1-0", ((Map<?, ?>) denied.get("decidingRule")).get("ruleId"));
        assertUnknownAsBefore(checkPoint(plain, Layer.of("accept", R.open("Drop"), R.hit("Accept"))), "second layer has an undecided drop");
        var mixed = run(checkPoint(open, Layer.of("accept", R.open("Drop"), R.hit("Accept"))), QUERY, EITHER);
        assertEquals("UNKNOWN", mixed.get("verdict")); assertEquals("ordered layer results", mixed.get("lookupReason"));
        var layers = (List<?>) mixed.get("layers");
        assertEquals("ALLOWED", ((Map<?, ?>) layers.get(0)).get("verdict")); assertNull(((Map<?, ?>) layers.get(0)).get("decidingRule"));
    }

    @Test void anInlineLayerCountsByItsOwnVerdictAndBothListsMustAllow() {
        var child = Layer.of(null, R.open("Accept"), R.hit("Accept"));
        assertAllowedEitherWay(checkPoint(Layer.of(null, R.enter(Kind.HIT, child))), 1, "undecided in the inline layer");
        assertAllowedEitherWay(checkPoint(Layer.of(null, R.open("Accept"), R.enter(Kind.HIT, child))), 2, "undecided in both");
        assertAllowedEitherWay(checkPoint(Layer.of(null, R.open("Accept"), R.enter(Kind.HIT, Layer.of(null, R.hit("Accept"))))), 1,
            "undecided in the parent only");
        assertAllowedEitherWay(checkPoint(Layer.of(null, R.enter(Kind.HIT, Layer.of("accept", R.open("Accept"), R.miss("Drop"))))), 1,
            "the end of the inline layer");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Drop"), R.enter(Kind.HIT, child))), "undecided drop in the parent");
        var parentDrop = run(checkPoint(Layer.of(null, R.open("Drop"), R.enter(Kind.HIT, child))), QUERY, EITHER);
        assertEquals("r0-1-1", ((Map<?, ?>) parentDrop.get("decidingRule")).get("ruleId"), "the later certain match is still shown");
        assertUnknownAsBefore(checkPoint(Layer.of("accept", R.open("Accept"), R.enter(Kind.HIT, Layer.of(null, R.hit("Drop"))))), "child drops");
        assertUnknownAsBefore(checkPoint(Layer.of(null, R.enter(Kind.HIT, Layer.of("accept", R.open("Drop"), R.hit("Accept"))))),
            "undecided drop in the child");
    }

    @Test void overAnAddressRangeACellOfSeveralPartsIsMergedAsBefore() {
        var objects = catalog();
        objects.put("low", object("low", "address", "ip-range: 203.0.113.0-203.0.113.127"));
        objects.put("high", object("high", "address", "ip-range: 203.0.113.128-203.0.113.255"));
        var rules = List.of(withSource(rule("r1", "any", "port", "allow", true), 1, new Cell(List.of("low", "high"), false)));
        var base = paloAlto(List.of(R.hit("allow")));
        var snapshot = new PolicySnapshot(base.metadata(), List.of(panSection("Shared", "pre-rulebase", rules.toArray(Rule[]::new))), objects);
        for (String source : List.of("203.0.113.0/24", "203.0.113.200", "192.0.2.1", "203.0.112.0/23")) {
            var query = new PolicyLookup.Query(source, "198.51.100.8", "tcp/443", null, null, null, null);
            assertEquals(run(snapshot, query, PolicyLookup.Reading.FIRST_MATCH), run(snapshot, query, EITHER), source);
        }
        assertEquals("ALLOWED", run(snapshot, new PolicyLookup.Query("203.0.113.0/24", "198.51.100.8", "tcp/443", null, null, null, null), EITHER)
            .get("verdict"));
    }

    // ---- oracle: every combination of "matches / does not match" for the undecided rules ------------------------------

    private enum Outcome { ALLOW, DENY, UNPROVEN }

    private static Outcome walk(Layer layer, BitSet matches, int[] next) {
        Outcome out = null;
        for (R r : layer.rules()) {
            boolean match = r.kind() == Kind.HIT || r.kind() == Kind.UNDECIDED && matches.get(next[0]++);
            // Every undecided rule keeps its number whether or not the walk reaches it.
            Outcome inner = r.child() == null ? null : walk(r.child(), matches, next);
            if (match && out == null) out = inner != null ? inner : Set.of("Accept", "allow").contains(r.action()) ? Outcome.ALLOW : Outcome.DENY;
        }
        if (out != null) return out;
        return layer.end() == null ? Outcome.UNPROVEN : layer.end().equals("accept") ? Outcome.ALLOW : Outcome.DENY;
    }

    private static Set<Outcome> everyCombination(List<Layer> layers) {
        int open = 0;
        for (Layer layer : layers) open += open(layer);
        Set<Outcome> seen = EnumSet.noneOf(Outcome.class);
        for (long mask = 0; mask < 1L << open; mask++) {
            BitSet matches = BitSet.valueOf(new long[] {mask}); int[] next = {0};
            Set<Outcome> perLayer = EnumSet.noneOf(Outcome.class);
            for (Layer layer : layers) perLayer.add(walk(layer, matches, next));
            seen.add(perLayer.contains(Outcome.DENY) ? Outcome.DENY : perLayer.contains(Outcome.UNPROVEN) ? Outcome.UNPROVEN : Outcome.ALLOW);
        }
        return seen;
    }

    private static int open(Layer layer) {
        int count = 0;
        for (R r : layer.rules()) count += (r.kind() == Kind.UNDECIDED ? 1 : 0) + (r.child() == null ? 0 : open(r.child()));
        return count;
    }

    private static boolean undecidedInlineLayer(Layer layer) {
        return layer.rules().stream().anyMatch(r -> r.child() != null && r.kind() == Kind.UNDECIDED);
    }

    private static Layer randomLayer(Random random, boolean checkPoint, boolean inline) {
        List<R> rules = new ArrayList<>();
        int size = 1 + random.nextInt(inline ? 5 : 3);
        boolean entered = false;
        for (int i = 0; i < size; i++) {
            Kind kind = Kind.values()[random.nextInt(3)];
            String action = random.nextInt(4) == 0 ? (checkPoint ? "Drop" : "deny") : checkPoint ? "Accept" : "allow";
            if (inline && !entered && random.nextInt(6) == 0) {
                entered = true;
                rules.add(R.enter(kind, randomLayer(random, checkPoint, false)));
            } else rules.add(new R(kind, action, null));
        }
        String end = !checkPoint ? null : Arrays.asList("accept", "drop", null).get(random.nextInt(3));
        return new Layer(end, rules);
    }

    @Test void allowedIsSaidOnlyWhenEveryCombinationAllows() {
        Map<String, Integer> seen = new TreeMap<>();
        for (int seed = 0; seed < 3000; seed++) {
            var random = new Random(seed);
            boolean cp = seed % 3 != 0;
            List<Layer> layers = new ArrayList<>();
            layers.add(randomLayer(random, cp, cp));
            if (cp && random.nextBoolean()) layers.add(randomLayer(random, true, true));
            var snapshot = cp ? checkPoint(layers.toArray(Layer[]::new)) : paloAlto(layers.get(0).rules());
            var body = run(snapshot, QUERY, EITHER);
            var first = run(snapshot, QUERY, PolicyLookup.Reading.FIRST_MATCH);
            Set<Outcome> outcomes = everyCombination(layers);
            String verdict = (String) body.get("verdict"), where = "seed " + seed + " " + layers + " " + body;
            if (verdict.equals("ALLOWED")) assertEquals(Set.of(Outcome.ALLOW), outcomes, where);
            if (verdict.equals("DENIED")) assertEquals(Set.of(Outcome.DENY), outcomes, where);
            // Without an undecided inline layer (kept UNKNOWN on purpose) nothing that surely allows stays UNKNOWN.
            if (outcomes.equals(Set.of(Outcome.ALLOW)) && layers.stream().noneMatch(PolicyLookupEitherWayTest::undecidedInlineLayer))
                assertEquals("ALLOWED", verdict, where);
            if (REASON.equals(body.get("lookupReason"))) {
                assertEquals("ALLOWED", verdict, where);
                assertNull(body.get("decidingRule"), where);
                assertFalse(undecided(body).isEmpty(), where);
                assertEquals("UNKNOWN", first.get("verdict"), where);
            } else assertEquals(first.get("verdict"), verdict, where);
            seen.merge((cp ? "CP " : "PAN ") + (REASON.equals(body.get("lookupReason")) ? "either way" : verdict), 1, Integer::sum);
        }
        for (String key : List.of("CP either way", "CP ALLOWED", "CP DENIED", "CP UNKNOWN", "PAN either way", "PAN UNKNOWN"))
            assertTrue(seen.getOrDefault(key, 0) >= 20, key + " is exercised: " + seen);
    }

    // ---- the path analysis' hop ---------------------------------------------------------------------------------------

    private static HopPolicyEvaluator.Verdict hop(PolicySnapshot snapshot, String deviceContext, HopPolicyEvaluator.Tuple tuple,
            String from, String to) {
        var device = new HopPolicyEvaluator.Device("device-tango", deviceContext, "SERIAL-SYNTH-01");
        return HopPolicyEvaluator.prepare(snapshot, device, HopPolicyEvaluator.Binding.NONE, HopPolicyEvaluator.DEFAULT_WORK,
            Instant.parse("2026-11-04T08:30:00Z"), null, Duration.ofDays(14), Map.of(), EITHER).security(tuple, from, to);
    }

    @Test void theHopSaysSoAndNamesNoDecidingRule() {
        var verdict = hop(checkPoint(Layer.of(null, R.open("Accept"), R.hit("Accept"))), "",
            new HopPolicyEvaluator.Tuple("203.0.113.8", "198.51.100.8", "tcp", 443), null, null);
        assertEquals("ALLOWED", verdict.verdict());
        assertEquals(HopPolicyEvaluator.EVERY_POSSIBLE_RULE_ALLOWS, verdict.reason());
        assertNull(verdict.decidingRule());
        assertEquals(1, verdict.undecidableRules().size());
        assertTrue(verdict.plain());
    }

    @Test void whatTheSurelyMatchingRuleRestsOnStaysACaveat() {
        String open = allow("RULE-TAG-01", "<target><tags><member>TAG-ALPHA</member></tags></target>");
        var toPublic = HopPaloAltoEvaluatorTest.CLIENT_TO_PUBLIC;
        var post = hop(panorama(open, "", allow("RULE-POST-01", ""), "", "IN_SYNC"), "vsys1", toPublic, "ZONE-UNTRUST", "ZONE-DMZ");
        assertEquals("ALLOWED", post.verdict()); assertEquals(HopPolicyEvaluator.EVERY_POSSIBLE_RULE_ALLOWS, post.reason());
        assertNull(post.decidingRule());
        assertEquals(List.of(HopPolicyEvaluator.PAN_LOCAL_RULES_NOT_COLLECTED), post.caveats());
        String appDefault = security("RULE-APPDEF-01", "any", "any", "any", "application-default", "APP-SYNTH-01", "allow", "");
        var assumed = hop(panorama(open + appDefault, ""), "vsys1", toPublic.with("198.51.100.20", "203.0.113.10", 9443), "ZONE-UNTRUST", "ZONE-DMZ");
        assertEquals(HopPolicyEvaluator.EVERY_POSSIBLE_RULE_ALLOWS, assumed.reason());
        assertEquals(List.of(HopPolicyEvaluator.APP_ID_ASSUMED), assumed.caveats());
    }

    // ---- the work limit follows the size of the policy ----------------------------------------------------------------

    private static final int GROUPS = 100, GROUP_MEMBERS = 500;

    private static String address(int n) { return "198." + (18 + (n >>> 15 & 1)) + "." + (n >>> 7 & 255) + "." + ((n & 127) * 2); }

    /** {@code rules} Check Point rules, each naming several groups of 500 hosts; one undecided rule first, "any" last. */
    private static PolicySnapshot large(int rules) {
        var objects = catalog();
        for (int g = 0; g < GROUPS; g++) {
            List<String> members = new ArrayList<>();
            for (int m = 0; m < GROUP_MEMBERS; m++) {
                int n = g * GROUP_MEMBERS + m; String id = "h" + n;
                objects.put(id, object(id, "address", "ipv4-address: " + address(n)));
                members.add(id);
            }
            objects.put("g" + g, new PolicyObject("g" + g, "OBJ-GROUP-" + g, "group", members, List.of(), "RESOLVED"));
        }
        List<Rule> out = new ArrayList<>();
        out.add(withSource(cpLayerRule("open", 1, "LAYER-0", "Accept"), 1, new Cell(List.of("dynamic"), false)));
        for (int i = 2; i < rules; i++)
            out.add(withSource(cpLayerRule("m" + i, i, "LAYER-0", "Accept"), i,
                new Cell(List.of("g" + i % GROUPS, "g" + (i * 7 + 1) % GROUPS, "host"), false)));
        out.add(withSource(cpLayerRule("last", rules, "LAYER-0", "Accept"), rules, new Cell(List.of("any"), false)));
        var base = snapshot(List.of(), objects); var m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), "CP", m.containerId(), m.containerName(), m.name(),
            m.collectedAt(), m.artefactRef(), m.targets()), List.of(cpSection("s0", null, out.toArray(Rule[]::new))), base.objects());
    }

    /** Work steps spent: preparing, then answering {@link #QUERY}. */
    private static int[] steps(PolicySnapshot snapshot) {
        List<PolicyNormalization.Budget> budgets = new ArrayList<>();
        PolicyNormalization.Budget.PROBE.set(budgets);
        try {
            var body = run(snapshot, QUERY, EITHER);
            assertEquals("ALLOWED", body.get("verdict"), String.valueOf(body.get("lookupReason")));
            assertEquals(REASON, body.get("lookupReason"));
        } finally { PolicyNormalization.Budget.PROBE.remove(); }
        assertEquals(2, budgets.size(), "one share to prepare, one to answer");
        int limit = PolicyLookup.sizedWork(snapshot);
        return new int[] {limit - budgets.get(0).left[0], limit - budgets.get(1).left[0], limit};
    }

    @Test void aLargePolicyWithLargeGroupsAnswersWithinItsSize() {
        for (int rules : List.of(1_000, 5_000, 17_000)) {
            var snapshot = large(rules);
            int[] steps = steps(snapshot);
            // Preparing: 20 steps a rule, the 100 groups once (3,000 each). Answering: 7 steps a rule.
            assertArrayEquals(new int[] {299_985 + 20 * rules, 7 * rules - 12, 1_600_080 + 72 * rules}, steps,
                rules + " rules: prepare, answer, limit");
            // The offline analysis and the cutover assessment keep their one pool of 250,000.
            assertEquals("analysis budget", run(snapshot, QUERY, PolicyLookup.Reading.FIRST_MATCH).get("lookupReason"));
        }
    }

    @Test void aPolicyAboveTheBoundStillSaysAnalysisBudget() {
        var names = new ArrayList<String>();
        for (int i = 0; i < 10_000; i++) names.add("host");
        List<String> refs = List.copyOf(names);
        List<R> rules = Collections.nCopies(1_000, R.hit("allow"));
        var base = paloAlto(rules);
        var wide = base.sections().get(0).rules().stream().map(r -> withSource(r, r.number(), new Cell(refs, false))).toArray(Rule[]::new);
        var snapshot = new PolicySnapshot(base.metadata(), List.of(panSection("Shared", "pre-rulebase", wide)), base.objects());
        assertEquals(PolicyLookup.MAX_SIZED_WORK, PolicyLookup.sizedWork(snapshot));
        var body = run(snapshot, QUERY, EITHER);
        assertEquals("UNKNOWN", body.get("verdict")); assertEquals("analysis budget", body.get("lookupReason"));
        assertEquals(HopPolicyEvaluator.DEFAULT_WORK, PolicyLookup.sizedWork(base), "never below the former limit");
    }
}
