package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.RuleTighteningValidator.*;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Proposed;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import java.math.BigInteger;
import java.util.*;
import org.junit.jupiter.api.Test;

/** The synthesis keeps relations whole, and the validator refutes proposals that do not. */
class RuleTighteningTest {
    static final Box ANY = new Box(List.of(Dim.ANY, Dim.ANY, Dim.ANY, Dim.ANY));
    static final Limits WIDE = new Limits(200_000, 500, Limits.MOST_ENTRIES, 30);
    static long ip(String text) { return PolicyRuleQuery.interval(text)[0]; }
    static Flow flow(String source, String destination, long service) { return new Flow(ip(source), ip(destination), service); }
    static List<String> results(List<Check> checks) { return checks.stream().map(Check::result).toList(); }
    static Set<Flow> fourRelations() {
        return Set.of(flow("192.0.2.10", "198.51.100.10", 443), flow("192.0.2.11", "198.51.100.10", 443),
            flow("192.0.2.20", "198.51.100.20", 1521), flow("192.0.2.30", "198.51.100.30", 22));
    }

    @Test void theValidatorOfSomeCellsFindsWhatTheyMustNotDo() {
        boolean[] pairs = {false, true, true};
        var good = List.of(new Proposed(List.of("0.0.0.0/32"), List.of("198.51.100.10/32"), List.of("tcp/443")),
            new Proposed(List.of("0.0.0.0/32"), List.of("198.51.100.20/32"), List.of("tcp/1521")),
            new Proposed(List.of("0.0.0.0/32"), List.of("198.51.100.30/32"), List.of("tcp/22")));
        assertEquals(List.of(PASS, PASS, PASS), results(validateCells(good, pairs, fourRelations(), ANY)));
        var narrowerOriginal = new Box(List.of(Dim.ANY, new Dim(false, Map.of("ipv4", List.of(new Range(ip("198.51.100.0"), ip("198.51.100.20"))))), Dim.ANY, Dim.ANY));
        assertEquals(List.of(FAIL, PASS, PASS), results(validateCells(good, pairs, fourRelations(), narrowerOriginal)));
        assertEquals(List.of(PASS, PASS, FAIL), results(validateCells(good.subList(0, 2), pairs, fourRelations(), ANY)));
        var crossed = List.of(new Proposed(List.of("0.0.0.0/32"), List.of("198.51.100.10/32", "198.51.100.20/32"), List.of("tcp/443", "tcp/1521")), good.get(2));
        assertEquals(List.of(PASS, FAIL, PASS), results(validateCells(crossed, pairs, fourRelations(), ANY)));
    }

    @Test void fourRelationsGiveThreeRulesAndNoCrossProduct() {
        var result = RuleTightening.synthesize(fourRelations(), Limits.DEFAULT);
        assertTrue(result.withinLimits()); assertEquals(3, result.rulesNeeded());
        assertEquals(List.of(
            new Proposed(List.of("192.0.2.10-192.0.2.11"), List.of("198.51.100.10"), List.of("tcp/443")),
            new Proposed(List.of("192.0.2.20"), List.of("198.51.100.20"), List.of("tcp/1521")),
            new Proposed(List.of("192.0.2.30"), List.of("198.51.100.30"), List.of("tcp/22"))), result.rules());
        assertEquals(BigInteger.valueOf(4), size(result.rules()));
        assertEquals(List.of(PASS, PASS, PASS), results(validate(result.rules(), fourRelations(), ANY)));
    }

    @Test void theGroupedRuleIsRefusedWithACounterexample() {
        var grouped = List.of(new Proposed(List.of("192.0.2.10/31", "192.0.2.20/32", "192.0.2.30/32"),
            List.of("198.51.100.10/32", "198.51.100.20/32", "198.51.100.30/32"), List.of("tcp/22", "tcp/443", "tcp/1521")));
        assertEquals(BigInteger.valueOf(36), size(grouped));
        var checks = validate(grouped, fourRelations(), ANY);
        assertEquals(List.of(PASS, FAIL, PASS), results(checks));
        assertFalse(fourRelations().contains(checks.get(1).counterexample()));
    }

    @Test void aGapInAddressesOrPortsIsNeverFilled() {
        var result = RuleTightening.synthesize(Set.of(flow("192.0.2.10", "198.51.100.1", 80), flow("192.0.2.15", "198.51.100.1", 80),
            flow("192.0.2.10", "198.51.100.1", 82), flow("192.0.2.15", "198.51.100.1", 82)), Limits.DEFAULT);
        assertEquals(List.of(new Proposed(List.of("192.0.2.10", "192.0.2.15"), List.of("198.51.100.1"), List.of("tcp/80", "tcp/82"))), result.rules());
    }

    @Test void tcpAndUdpOfOnePortStayApart() {
        var observed = Set.of(flow("192.0.2.1", "198.51.100.1", 53), flow("192.0.2.2", "198.51.100.1", RuleTightening.UDP_OFFSET + 53));
        var result = RuleTightening.synthesize(observed, Limits.DEFAULT);
        assertEquals(2, result.rulesNeeded());
        var swapped = List.of(new Proposed(List.of("192.0.2.1/32"), List.of("198.51.100.1/32"), List.of("udp/53")), result.rules().get(1));
        assertEquals(List.of(PASS, FAIL, FAIL), results(validate(swapped, observed, ANY)));
        // The last tcp port and the first udp port are neighbours only in the key space, never in one entry.
        var edge = Set.of(flow("192.0.2.1", "198.51.100.1", 65535), flow("192.0.2.1", "198.51.100.1", RuleTightening.UDP_OFFSET));
        var both = RuleTightening.synthesize(edge, Limits.DEFAULT);
        assertEquals(List.of("tcp/65535", "udp/0"), both.rules().get(0).service());
        assertEquals(List.of(PASS, PASS, PASS), results(validate(both.rules(), edge, ANY)));
    }

    @Test void randomRelationsAreKeptExactlyAndInAnyInputOrder() {
        var random = new Random(20261224);
        for (int run = 0; run < 400; run++) {
            Set<Flow> observed = new HashSet<>();
            for (int i = 0, n = 1 + random.nextInt(60); i < n; i++)
                observed.add(new Flow(ip("192.0.2.0") + random.nextInt(6), ip("198.51.100.0") + random.nextInt(6), (random.nextBoolean() ? 0 : RuleTightening.UDP_OFFSET) + 440 + random.nextInt(5)));
            var result = RuleTightening.synthesize(observed, WIDE);
            assertEquals(List.of(PASS, PASS, PASS), results(validate(result.rules(), observed, ANY)));
            assertEquals(BigInteger.valueOf(observed.size()), size(result.rules()), "the rules partition the relations");
            assertTrue(result.rulesNeeded() <= observed.size());
            var shuffled = new ArrayList<>(observed); Collections.shuffle(shuffled, random);
            assertEquals(result, RuleTightening.synthesize(shuffled, WIDE));
            // Break the proposal in three ways; the validator must notice each one.
            var rules = new ArrayList<>(result.rules()); var hit = rules.remove(random.nextInt(rules.size()));
            if (!rules.isEmpty()) assertEquals(FAIL, validate(rules, observed, ANY).get(2).result(), "a dropped rule loses traffic");
            var wider = new ArrayList<>(rules); wider.add(new Proposed(hit.source(), hit.destination(), List.of("tcp/0-65535")));
            assertEquals(FAIL, validate(wider, observed, ANY).get(1).result());
            var moved = new ArrayList<>(rules); moved.add(new Proposed(List.of("203.0.113.0/24"), hit.destination(), hit.service()));
            assertEquals(FAIL, validate(moved, observed, ANY).get(1).result());
        }
    }

    @Test void aRuleOutsideTheOriginalIsRefused() {
        long net = ip("192.0.2.0");
        var original = new Box(List.of(new Dim(false, Map.of("ipv4", List.of(new Range(net, net + 127)))), Dim.ANY, new Dim(false, Map.of("tcp", List.of(new Range(443, 443)))), Dim.ANY));
        var observed = Set.of(flow("192.0.2.200", "198.51.100.1", 443));
        var checks = validate(List.of(new Proposed(List.of("192.0.2.200/32"), List.of("198.51.100.1/32"), List.of("tcp/443"))), observed, original);
        assertEquals(List.of(FAIL, PASS, PASS), results(checks)); assertEquals(observed.iterator().next(), checks.get(0).counterexample());
        var udp = Set.of(flow("192.0.2.1", "198.51.100.1", RuleTightening.UDP_OFFSET + 443));
        assertEquals(FAIL, validate(List.of(new Proposed(List.of("192.0.2.1/32"), List.of("198.51.100.1/32"), List.of("udp/443"))), udp, original).get(0).result());
    }

    @Test void unreadableProposalsAreIndeterminateNeverPassed() {
        var observed = Set.of(flow("192.0.2.1", "198.51.100.1", 443)); var one = List.of("198.51.100.1/32"); var port = List.of("tcp/443");
        for (var bad : List.of(new Proposed(List.of("192.0.2.1/24"), one, port), new Proposed(List.of("192.0.2.1-"), one, port), new Proposed(List.of(), one, port),
                new Proposed(List.of("any"), one, port), new Proposed(List.of("192.0.2.1/32", "192.0.2.0/24"), one, port), new Proposed(List.of("192.0.2.1/32"), one, List.of("icmp/8")),
                new Proposed(List.of("192.0.2.1/32"), one, List.of("tcp/500-400")), new Proposed(List.of("192.0.2.1/32"), one, List.of("tcp/70000"))))
            assertEquals(List.of(INDETERMINATE, INDETERMINATE, INDETERMINATE), results(validate(List.of(bad), observed, ANY)), bad.toString());
        assertEquals(INDETERMINATE, validate(List.of(), observed, ANY).get(0).result());
    }

    @Test void consecutiveAddressesAreOneRangeAndAGapSeparatesThem() {
        var observed = new HashSet<Flow>();
        // .0 to .3 is a whole subnet and is still written as a range; .4 is missing; .5 stands alone.
        for (int last : new int[] {0, 1, 2, 3, 5}) observed.add(flow("192.0.2." + last, "198.51.100.1", 443));
        var result = RuleTightening.synthesize(observed, Limits.DEFAULT);
        assertEquals(List.of(new Proposed(List.of("192.0.2.0-192.0.2.3", "192.0.2.5"), List.of("198.51.100.1"), List.of("tcp/443"))), result.rules());
        assertEquals(List.of(PASS, PASS, PASS), results(validate(result.rules(), observed, ANY)));
        var bridged = List.of(new Proposed(List.of("192.0.2.0-192.0.2.5"), List.of("198.51.100.1"), List.of("tcp/443")));
        assertEquals(List.of(PASS, FAIL, PASS), results(validate(bridged, observed, ANY)));
    }

    @Test void rangesAtBothEndsOfTheAddressSpace() {
        var observed = Set.of(flow("0.0.0.0", "198.51.100.1", 443), flow("0.0.0.1", "198.51.100.1", 443),
            flow("255.255.255.254", "198.51.100.1", 443), flow("255.255.255.255", "198.51.100.1", 443));
        var result = RuleTightening.synthesize(observed, Limits.DEFAULT);
        assertEquals(List.of("0.0.0.0-0.0.0.1", "255.255.255.254-255.255.255.255"), result.rules().get(0).source());
        assertEquals(List.of(PASS, PASS, PASS), results(validate(result.rules(), observed, ANY)));
    }

    @Test void bothParsersReadRangesSingleAddressesAndBlocksAndRefuseTheRest() {
        var dimension = PolicyInsightsObservedNarrower.Dimension.SOURCE;
        var observed = Set.of(flow("192.0.2.8", "198.51.100.1", 443), flow("192.0.2.9", "198.51.100.1", 443));
        for (String good : new String[] {"192.0.2.8-192.0.2.9", "192.0.2.8/31"}) {
            assertEquals(new PolicyInsightsObservedNarrower.Range(ip("192.0.2.8"), ip("192.0.2.9")), PolicyInsightsObservedNarrowerFacts.parse(dimension, good));
            assertEquals(List.of(PASS, PASS, PASS), results(validate(List.of(new Proposed(List.of(good), List.of("198.51.100.1"), List.of("tcp/443"))), observed, ANY)));
        }
        assertEquals(new PolicyInsightsObservedNarrower.Range(ip("192.0.2.8"), ip("192.0.2.8")), PolicyInsightsObservedNarrowerFacts.parse(dimension, "192.0.2.8"));
        for (String bad : new String[] {"", "192.0.2", "192.0.2.256", "192.0.2.9-192.0.2.8", "192.0.2.8-", "-192.0.2.8", "192.0.2.8-9",
                "192.0.2.8-192.0.2.9-192.0.2.10", "192.0.2.8-192.0.2.9/31", "192.0.2.8/"}) {
            assertThrows(IllegalArgumentException.class, () -> PolicyInsightsObservedNarrowerFacts.parse(dimension, bad), bad);
            var rules = List.of(new Proposed(List.of(bad), List.of("198.51.100.1"), List.of("tcp/443")));
            assertEquals(INDETERMINATE, validate(rules, observed, ANY).get(0).result(), bad);
        }
    }

    @Test void passingALimitProposesNothingInsteadOfWidening() {
        var rules = RuleTightening.synthesize(fourRelations(), Limits.DEFAULT.withMaxRules(2));
        assertFalse(rules.withinLimits()); assertEquals(3, rules.rulesNeeded()); assertTrue(rules.rules().isEmpty());
        var entries = RuleTightening.synthesize(Set.of(flow("192.0.2.1", "198.51.100.1", 80), flow("192.0.2.3", "198.51.100.1", 80)), new Limits(10, 10, 1, 1));
        assertFalse(entries.withinLimits()); assertTrue(entries.rules().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> RuleTightening.synthesize(fourRelations(), new Limits(3, 10, 10, 1)));
        assertThrows(IllegalArgumentException.class, () -> RuleTightening.synthesize(Set.of(), Limits.DEFAULT));
    }

    @Test void theLargestAllowedInputEndsInBoundedTime() {
        var random = new Random(7); Set<Flow> observed = new HashSet<>();
        while (observed.size() < Limits.DEFAULT.maxFlows()) observed.add(new Flow(ip("10.0.0.0") + random.nextInt(4000), ip("10.64.0.0") + random.nextInt(400), random.nextInt(40)));
        assertTimeoutPreemptively(TestTimeouts.scaledSeconds(120), () -> {
            long start = System.nanoTime();
            var result = RuleTightening.synthesize(observed, WIDE.withMaxRules(Limits.MOST_RULES));
            System.out.println("RULE_TIGHTENING_MEASURE relations=" + observed.size() + " rulesNeeded=" + result.rulesNeeded() + " synthesisMs=" + (System.nanoTime() - start) / 1_000_000);
        });
    }
}
