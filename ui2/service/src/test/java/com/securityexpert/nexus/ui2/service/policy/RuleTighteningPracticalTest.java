package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.csv;
import static com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysisTest.*;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysis.Seen;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningPractical.Network;
import java.math.BigInteger;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** The findings of the practical proposal, each at its threshold. Addresses are documentation and benchmark ranges only. */
class RuleTighteningPracticalTest {
    private static final LocalDate BASE = LocalDate.parse("2026-01-01");
    private static final long CLIENTS = ip("198.51.100.0"), SERVERS = ip("198.18.0.0"), TARGET = ip("203.0.113.10");

    private static long ip(String text) {
        long value = 0;
        for (String octet : text.split("\\.")) value = value * 256 + Integer.parseInt(octet);
        return value;
    }

    /** A log under construction, the stored facts about its addresses and the broad rule. */
    private static final class Log {
        final Map<Flow, Seen> flows = new HashMap<>();
        final Map<Flow, RuleTighteningPractical.Daily> daily = new HashMap<>();
        final List<LocalDate> days = IntStream.range(0, 120).mapToObj(BASE::plusDays).toList();
        final Set<Long> firewall = new HashSet<>();
        final Map<Long, Network> networks = new HashMap<>();
        final Set<String> off = new HashSet<>();
        long allowedPorts = 131_072;
        boolean timed = true;
        RuleTightening.Limits limits = RuleTightening.Limits.DEFAULT;
        Integer levelWork;
        List<Range> destinations = List.of(new Range(0, 0xffffffffL));

        Log row(long source, long destination, int port, int day, long count) {
            var flow = new Flow(source, destination, port);
            Seen seen = flows.computeIfAbsent(flow, k -> new Seen());
            seen.add(count, BASE.plusDays(day).atStartOfDay(ZoneOffset.UTC).toInstant());
            seen.seenOn(day);
            daily.computeIfAbsent(flow, k -> new RuleTighteningPractical.Daily()).add(day, count);
            return this;
        }
        /** Days {@code from} to {@code to}, with more connections than a rare relation has. */
        Log steady(long source, long destination, int port, int from, int to) {
            for (int day = from; day <= to; day++) row(source, destination, port, day, 20);
            return this;
        }

        Map<String, Object> run() {
            var any = List.of(new Range(0, 0xffffffffL));
            var ports = List.of(new Range(0, 65535));
            var box = new Box(List.of(new Dim(false, Map.of("ipv4", any)), new Dim(false, Map.of("ipv4", destinations)),
                new Dim(false, Map.of("tcp", ports, "udp", ports)), Dim.ANY));
            var facts = new RuleTighteningPractical.Facts() {
                @Override public Set<Long> firewallAddresses(Set<Long> among) { return firewall; }
                @Override public Map<Long, Network> networksOf(Set<Long> addresses) { return networks; }
            };
            var options = levelWork == null ? new RuleTighteningPractical.Options(facts, off) : new RuleTighteningPractical.Options(facts, off, levelWork);
            return RuleTighteningPractical.evaluate(options, flows, daily, days, timed, box, BigInteger.valueOf(allowedPorts), limits, 99);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> answer, String key) { return (List<Map<String, Object>>) answer.get(key); }
    private static Map<String, Object> finding(Map<String, Object> answer, String id) {
        return list(answer, "findings").stream().filter(f -> f.get("id").equals(id)).findFirst().orElse(null);
    }
    private static Log other(int day) { return new Log().steady(ip("192.0.2.200"), ip("203.0.113.200"), 8443, 0, day); }

    @Test void aFirewallsOwnAddressIsLeftOutUnlessSwitchedOff() {
        var log = other(2).row(ip("192.0.2.1"), TARGET, 22, 0, 3);
        log.firewall.add(TARGET);
        var answer = log.run();
        var finding = finding(answer, "FIREWALL_OWN_ADDRESS");
        assertEquals(true, finding.get("applied")); assertEquals("LEFT_OUT", finding.get("effect"));
        assertEquals(List.of("203.0.113.10"), finding.get("values")); assertEquals(3L, finding.get("flowCount"));
        assertFalse(finding.containsKey("network"));
        assertEquals(1, answer.get("leftOutFlows")); assertEquals(3L, answer.get("leftOutCount"));
        assertFalse(answer.get("rules").toString().contains("203.0.113.10"));
        assertEquals(99, answer.get("rulesExact"));

        log.off.add("FIREWALL_OWN_ADDRESS");
        var kept = log.run();
        assertEquals(false, finding(kept, "FIREWALL_OWN_ADDRESS").get("applied"));
        assertEquals(0, kept.get("leftOutFlows"));
        assertTrue(kept.get("rules").toString().contains("203.0.113.10"));
    }

    private static Map<String, Object> sweep(int ports, long allowed) {
        var log = other(2);
        log.allowedPorts = allowed;
        for (int port = 1; port <= ports; port++) log.row(ip("192.0.2.1"), TARGET, port, 0, 20);
        return finding(log.run(), "PORT_SWEEP:192.0.2.1");
    }

    @Test void aPortSweepNeedsTenPortsAndHalfOfWhatTheRuleAllows() {
        assertEquals(List.of("192.0.2.1"), sweep(10, 20).get("values"));
        assertNull(sweep(9, 18));
        assertNull(sweep(10, 21));
        assertNotNull(sweep(500, 1000));
        assertNull(sweep(600, 1001));
    }

    private static Map<String, Object> client(int days, boolean client) {
        var log = other(9);
        for (int day = 0; day < days; day++) log.row(CLIENTS + 7, TARGET, 443, day, 20);
        log.networks.put(CLIENTS + 7, new Network(CLIENTS, 24, client, "synthetic"));
        return finding(log.run(), "CLIENT_SOURCE");
    }

    @Test void aClientSeenOnAtMostThreeDaysIsLeftOut() {
        assertEquals(3, client(3, true).get("daysSeen"));
        assertNull(client(4, true));
        assertNull(client(3, false));
    }

    private static Map<String, Object> rare(int lastDay, long count) {
        return finding(other(lastDay).row(ip("192.0.2.1"), TARGET, 443, 4, count).run(), "RARE_FLOW");
    }

    @Test void aRelationSeenOnceAndRarelyIsLeftOutOfAMonthLongLog() {
        assertEquals(List.of("192.0.2.1 > 203.0.113.10 tcp/443"), rare(29, 10).get("values"));
        assertNull(rare(29, 11));
        assertNull(rare(28, 10));
    }

    private static Map<String, Object> stopped(int logLastDay, int sourceLastDay, int sourceDays) {
        return finding(other(logLastDay).steady(ip("192.0.2.1"), TARGET, 443, sourceLastDay - sourceDays + 1, sourceLastDay).run(), "STOPPED_SOURCE");
    }

    @Test void aSourceThatStoppedMoreThanTwoWeeksBeforeTheEndIsLeftOut() {
        assertEquals(List.of("192.0.2.1"), stopped(44, 29, 5).get("values"));
        assertNull(stopped(44, 30, 5));
        assertNull(stopped(44, 29, 4));
        assertNull(stopped(43, 20, 5));
    }

    @Test void aLogWithoutTimesGivesNoFindingThatRestsOnDays() {
        var log = other(89).steady(ip("192.0.2.1"), TARGET, 443, 0, 9).row(CLIENTS + 7, TARGET, 443, 0, 1);
        log.networks.put(CLIENTS + 7, new Network(CLIENTS, 24, true, null));
        log.timed = false;
        var answer = log.run();
        assertNull(finding(answer, "CLIENT_SOURCE")); assertNull(finding(answer, "STOPPED_SOURCE")); assertNull(finding(answer, "RARE_FLOW"));
        assertNull(answer.get("replay"));
    }

    /** One source reaches {@code addresses} servers of one /24; two come late and two go early. */
    private static Log changing(int addresses, int prefix) {
        var log = new Log();
        for (int i = 0; i < addresses; i++) {
            int from = i < 2 ? 30 : 0, to = i >= addresses - 2 ? 50 : 59;
            log.steady(ip("192.0.2.1"), SERVERS + i * 2 + 1, 443, from, to);
            log.networks.put(SERVERS + i * 2 + 1, new Network(SERVERS, prefix, false, "platform"));
        }
        return log;
    }

    @Test void changingAddressesAreWrittenAsTheirNetwork() {
        var log = changing(5, 24);
        var answer = log.run();
        var finding = finding(answer, "CHANGING_ADDRESSES:198.18.0.0/24");
        assertEquals("NETWORK", finding.get("effect")); assertEquals("198.18.0.0/24", finding.get("network"));
        assertEquals("platform", finding.get("networkName")); assertEquals(256L, finding.get("networkAddresses"));
        assertEquals(5, finding.get("valuesTotal"));
        var rule = list(answer, "rules").get(0);
        assertEquals(List.of("198.18.0.0/24"), rule.get("destination"));
        assertEquals("251", rule.get("unobservedCombinations"));
        assertEquals("251", answer.get("unobservedCombinations"));
        assertEquals(5, answer.get("coveredFlows"));
        var replay = (Map<?, ?>) answer.get("replay");
        assertEquals(40, replay.get("learnedDays")); assertEquals(20, replay.get("replayedDays"));

        for (String id : new String[]{"CHANGING_ADDRESSES:198.18.0.0/24", "CHANGING_ADDRESSES"}) {
            var off = changing(5, 24);
            off.off.add(id);
            var kept = off.run();
            assertEquals(false, finding(kept, "CHANGING_ADDRESSES:198.18.0.0/24").get("applied"));
            assertFalse(kept.get("rules").toString().contains("/24"));
        }
    }

    private static List<Range> allBut(long excluded) { return List.of(new Range(0, excluded - 1), new Range(excluded + 1, 0xffffffffL)); }

    @Test void aNetworkIsWrittenOnlyWithinItsLimits() {
        assertNull(finding(changing(4, 24).run(), "CHANGING_ADDRESSES:198.18.0.0/24"));
        assertNotNull(finding(changing(5, 16).run(), "CHANGING_ADDRESSES:198.18.0.0/16"));
        assertNull(finding(changing(5, 15).run(), "CHANGING_ADDRESSES:198.18.0.0/15"));
        var narrow = changing(5, 24);
        narrow.destinations = List.of(new Range(SERVERS, SERVERS + 127));
        var answer = narrow.run();
        assertNull(finding(answer, "CHANGING_ADDRESSES:198.18.0.0/24"));
        assertEquals(List.of(), answer.get("reasons"));
        // One excluded host inside the network is enough; one beside it changes nothing.
        var beside = changing(5, 24);
        beside.destinations = allBut(SERVERS + 200);
        assertNull(finding(beside.run(), "CHANGING_ADDRESSES:198.18.0.0/24"));
        assertFalse(beside.run().get("rules").toString().contains("/24"));
        beside.destinations = allBut(SERVERS + 256);
        assertNotNull(finding(beside.run(), "CHANGING_ADDRESSES:198.18.0.0/24"));
        // No IPAM fact: no finding, never a guess.
        var unknown = changing(5, 24);
        unknown.networks.clear();
        assertNull(finding(unknown.run(), "CHANGING_ADDRESSES:198.18.0.0/24"));
    }

    /** Source A reaches {@code shared} servers, source B one other: together they open {@code shared + 1} of {@code 2 * shared + 2}. */
    private static Map<String, Object> two(int shared, String off) {
        var log = new Log();
        // Over two days, so that fifty servers are not a scan.
        for (int i = 0; i < shared; i++) log.row(ip("192.0.2.1"), SERVERS + i * 2, 443, i % 2, 20);
        log.row(ip("192.0.2.2"), SERVERS + 1001, 443, 0, 20);
        if (off != null) log.off.add(off);
        return log.run();
    }

    @Test void similarRulesAreMergedOnlyWithinTheThresholds() {
        var merged = two(49, null);
        assertEquals(1, merged.get("rulesPractical"));
        assertEquals("50", merged.get("unobservedCombinations"));
        assertEquals(List.of("1"), finding(merged, "SIMILAR_RULES").get("values"));
        assertEquals("MERGED", finding(merged, "SIMILAR_RULES").get("effect"));
        var apart = two(50, null);
        assertEquals(2, apart.get("rulesPractical"));
        assertNull(finding(apart, "SIMILAR_RULES"));
        var off = two(49, "SIMILAR_RULES");
        assertEquals(2, off.get("rulesPractical"));
        assertEquals(false, finding(off, "SIMILAR_RULES").get("applied"));
        assertEquals(List.of("1", "2"), finding(off, "SIMILAR_RULES").get("values"));
        assertEquals("0", off.get("unobservedCombinations"));
        // Three of four combinations unobserved over two ports and two servers: more than half.
        var far = new Log().row(ip("192.0.2.1"), SERVERS, 443, 0, 20).row(ip("192.0.2.2"), SERVERS + 2, 22, 0, 20).run();
        assertEquals(2, far.get("rulesPractical"));
    }

    /** The shape of the decision record: a changing platform network, a scanner of the firewall, clients and stopped sources. */
    private static Log estate() {
        var log = new Log();
        for (int s = 0; s < 20; s++) for (int d = 0; d < 12; d++) {
            // Every source reaches its own few of the addresses, and which ones exist changes over time.
            if ((s + d) % 3 == 0) continue;
            int from = d < 3 ? 35 : 0, to = d >= 9 ? 70 : 93;
            log.steady(ip("192.0.2.1") + s, SERVERS + d * 4 + 3, 443, from, to);
        }
        for (int d = 0; d < 12; d++) log.networks.put(SERVERS + d * 4 + 3, new Network(SERVERS, 24, false, "platform"));
        for (int i = 0; i < 6; i++) {
            long own = ip("203.0.113.1") + i;
            log.firewall.add(own);
            log.row(ip("192.0.2.250"), own, 1000 + i, 5, 2);
        }
        for (int i = 0; i < 5; i++) {
            log.row(CLIENTS + 10 + i, TARGET + i, 3389, 40 + i, 50);
            log.networks.put(CLIENTS + 10 + i, new Network(CLIENTS, 24, true, null));
        }
        for (int i = 0; i < 4; i++) log.steady(ip("192.0.2.100") + i * 2, TARGET + 20 + i, 1521 + i, 0, 20);
        return log;
    }

    @Test void theRecordsCaseGivesClearlyFewerRulesThanTheExactOne() {
        var log = estate();
        int exact = RuleTightening.synthesize(log.flows.keySet(), RuleTightening.Limits.DEFAULT).rulesNeeded();
        var answer = log.run();
        assertEquals(List.of(), answer.get("reasons"), answer.toString());
        assertTrue((int) answer.get("rulesPractical") * 3 < exact, answer.get("rulesPractical") + " of " + exact);
        assertNotNull(finding(answer, "FIREWALL_OWN_ADDRESS")); assertNotNull(finding(answer, "CLIENT_SOURCE"));
        assertNotNull(finding(answer, "STOPPED_SOURCE")); assertNotNull(finding(answer, "CHANGING_ADDRESSES:198.18.0.0/24"));
        assertEquals(log.flows.size(), (int) answer.get("coveredFlows") + (int) answer.get("leftOutFlows"));
        var replay = (Map<?, ?>) answer.get("replay");
        assertEquals(62, replay.get("learnedDays")); assertEquals(32, replay.get("replayedDays"));
        assertTrue((long) replay.get("practicalCut") <= (long) replay.get("exactCut"), replay.toString());
        assertEquals(answer, estate().run(), "equal input gives an equal answer");
    }

    private static Map<String, Object> level(Map<String, Object> answer, String id) {
        return list(answer, "levels").stream().filter(l -> l.get("id").equals(id)).findFirst().orElseThrow();
    }

    @Test void exactWithoutNoiseIsTheExactRulesOfWhatTheFindingsKeep() {
        var log = other(2).row(ip("192.0.2.1"), TARGET, 22, 0, 3);
        log.firewall.add(TARGET);
        var answer = log.run();
        assertEquals(List.of("EXACT_CLEAN", "FEWEST"), list(answer, "levels").stream().map(l -> l.get("id")).toList());
        var clean = level(answer, "EXACT_CLEAN");
        assertEquals(1, clean.get("ruleCount")); assertEquals("0", clean.get("unobservedCombinations"));
        var rule = list(clean, "rules").get(0);
        assertEquals(List.of("192.0.2.200"), rule.get("source")); assertEquals(List.of("203.0.113.200"), rule.get("destination"));
        assertEquals(List.of("tcp/8443"), rule.get("service")); assertEquals("0", rule.get("unobservedCombinations"));
        assertEquals(1, clean.get("coveredFlows")); assertEquals(60L, clean.get("coveredCount"));
        assertEquals(1, clean.get("leftOutFlows")); assertEquals(3L, clean.get("leftOutCount"));
        assertEquals(List.of(), clean.get("reasons")); assertNull(clean.get("replay"));

        log.off.add("FIREWALL_OWN_ADDRESS");
        var kept = level(log.run(), "EXACT_CLEAN");
        assertEquals(2, kept.get("ruleCount")); assertEquals(0, kept.get("leftOutFlows"));
        assertTrue(kept.get("rules").toString().contains("203.0.113.10"));
    }

    @Test void aLevelWithNothingLeftSaysSo() {
        var log = new Log().row(ip("192.0.2.1"), TARGET, 22, 0, 3);
        log.firewall.add(TARGET);
        var answer = log.run();
        for (var level : list(answer, "levels")) {
            assertEquals(List.of("ONLY_LEFT_OUT_FLOWS"), level.get("reasons")); assertEquals(0, level.get("ruleCount"));
            assertEquals(1, level.get("leftOutFlows"));
        }
    }

    /** One source reaches {@code addresses} servers of one network on tcp 443, all on one day. */
    private static Log servers(int addresses, int prefix) {
        var log = new Log();
        for (int i = 0; i < addresses; i++) {
            log.row(ip("192.0.2.1"), SERVERS + i * 2 + 1, 443, 0, 20);
            log.networks.put(SERVERS + i * 2 + 1, new Network(SERVERS, prefix, false, "platform"));
        }
        return log;
    }

    @Test void fewestRulesWritesAKnownNetworkForThreeAddresses() {
        var answer = servers(3, 24).run();
        assertEquals("0", answer.get("unobservedCombinations"));
        assertEquals(3, ((List<?>) list(answer, "rules").get(0).get("destination")).size());
        var fewest = level(answer, "FEWEST");
        assertEquals(List.of(), fewest.get("reasons"));
        assertEquals(List.of("198.18.0.0/24"), list(fewest, "rules").get(0).get("destination"));
        assertEquals("253", fewest.get("unobservedCombinations")); assertEquals("253", list(fewest, "rules").get(0).get("unobservedCombinations"));
        assertEquals(3, fewest.get("coveredFlows")); assertEquals(60L, fewest.get("coveredCount"));
        assertEquals("0", level(answer, "EXACT_CLEAN").get("unobservedCombinations"));
        assertEquals("125", level(servers(3, 25).run(), "FEWEST").get("unobservedCombinations"));
    }

    @Test void aNetworkIsWrittenByFewestRulesOnlyWithinItsBounds() {
        assertEquals("0", level(servers(2, 24).run(), "FEWEST").get("unobservedCombinations"));
        for (String id : new String[]{"CHANGING_ADDRESSES:198.18.0.0/24", "CHANGING_ADDRESSES"}) {
            var off = servers(3, 24);
            off.off.add(id);
            assertEquals("0", level(off.run(), "FEWEST").get("unobservedCombinations"));
        }
        var outside = servers(3, 24);
        outside.destinations = List.of(new Range(SERVERS, SERVERS + 127));
        var fewest = level(outside.run(), "FEWEST");
        assertEquals(List.of(), fewest.get("reasons")); assertEquals("0", fewest.get("unobservedCombinations"));
        outside.destinations = allBut(SERVERS + 200);
        var excluded = level(outside.run(), "FEWEST");
        assertEquals(List.of(), excluded.get("reasons")); assertEquals("0", excluded.get("unobservedCombinations"));
        assertFalse(excluded.get("rules").toString().contains("/24"));
        // Three addresses, but only two of them on the same service.
        var services = servers(2, 24).row(ip("192.0.2.1"), SERVERS + 5, 22, 0, 20);
        services.networks.put(SERVERS + 5, new Network(SERVERS, 24, false, "platform"));
        assertFalse(level(services.run(), "FEWEST").get("rules").toString().contains("/24"));
    }

    @Test void fewestRulesWritesASourceNetworkToo() {
        var log = new Log();
        for (int i = 0; i < 3; i++) {
            log.row(CLIENTS + i * 2 + 1, TARGET, 443, 0, 20);
            log.networks.put(CLIENTS + i * 2 + 1, new Network(CLIENTS, 24, false, "users"));
        }
        var fewest = level(log.run(), "FEWEST");
        assertEquals(List.of("198.51.100.0/24"), list(fewest, "rules").get(0).get("source"));
        assertEquals("253", fewest.get("unobservedCombinations"));
    }

    /** Three sources of one network of {@code prefix}, in different /24 parts of it, reach one server with one service. */
    private static Log branch(int prefix) {
        var log = new Log();
        for (long source : new long[]{SERVERS + 1, SERVERS + 257, SERVERS + 769}) {
            log.row(source, TARGET, 443, 0, 20);
            log.networks.put(source, new Network(SERVERS, prefix, false, "branch"));
        }
        return log;
    }

    @Test void fewestRulesWritesALargerKnownNetwork() {
        var fewest = level(branch(22).run(), "FEWEST");
        assertEquals(List.of(), fewest.get("reasons"));
        assertEquals(List.of("198.18.0.0/22"), list(fewest, "rules").get(0).get("source"));
        assertEquals("1021", fewest.get("unobservedCombinations"));
    }

    @Test void fewestRulesWritesNoNetworkWiderThanSixteenBits() {
        var fewest = level(branch(15).run(), "FEWEST");
        assertEquals(List.of(), fewest.get("reasons"));
        assertEquals(3, ((List<?>) list(fewest, "rules").get(0).get("source")).size());
        assertEquals("0", fewest.get("unobservedCombinations"));
    }

    /** {@code pairs} sources that each reach a server of their own. */
    private static Log diagonal(int pairs) {
        var log = new Log();
        for (int i = 0; i < pairs; i++) log.row(ip("192.0.2.1") + i * 2, SERVERS + i * 2, 443, 0, 20);
        return log;
    }

    @Test void fewestRulesMergesUpToThreeQuartersUnobserved() {
        var four = diagonal(4).run();
        assertEquals(2, four.get("rulesPractical"));
        assertEquals(1, level(four, "FEWEST").get("ruleCount"));
        assertEquals("12", level(four, "FEWEST").get("unobservedCombinations"));
        assertEquals(4, level(four, "EXACT_CLEAN").get("ruleCount"));
        // Five would leave four of five unobserved in one rule.
        assertEquals(2, level(diagonal(5).run(), "FEWEST").get("ruleCount"));
        var off = diagonal(4);
        off.off.add("SIMILAR_RULES");
        assertEquals(4, level(off.run(), "FEWEST").get("ruleCount"));
    }

    @Test void aLevelThatPassesALimitSaysSoAndTheOthersAreShown() {
        var log = diagonal(4);
        log.limits = RuleTightening.Limits.DEFAULT.withMaxRules(1);
        var answer = log.run();
        assertEquals(List.of("RULE_LIMIT_EXCEEDED"), answer.get("reasons"));
        assertEquals(List.of("RULE_LIMIT_EXCEEDED"), level(answer, "EXACT_CLEAN").get("reasons"));
        assertEquals(List.of(), level(answer, "FEWEST").get("reasons"));
        assertEquals(1, level(answer, "FEWEST").get("ruleCount"));

        var budget = diagonal(5);
        budget.levelWork = 1;
        var short_ = budget.run();
        assertEquals(List.of("ANALYSIS_BUDGET_EXCEEDED"), level(short_, "FEWEST").get("reasons"));
        assertEquals(List.of(), level(short_, "FEWEST").get("rules"));
        assertEquals(5, level(short_, "EXACT_CLEAN").get("ruleCount"));
        assertEquals(3, short_.get("rulesPractical")); assertEquals(List.of(), short_.get("reasons"));
    }

    @Test void theLevelsOfTheRecordsCaseStandFromStrictToWide() {
        var log = estate();
        var answer = log.run();
        var clean = level(answer, "EXACT_CLEAN"); var fewest = level(answer, "FEWEST");
        assertEquals(List.of(), clean.get("reasons")); assertEquals(List.of(), fewest.get("reasons"));
        assertEquals("0", clean.get("unobservedCombinations"));
        assertTrue(new BigInteger((String) fewest.get("unobservedCombinations")).compareTo(new BigInteger((String) answer.get("unobservedCombinations"))) >= 0);
        assertTrue((int) fewest.get("ruleCount") <= (int) answer.get("rulesPractical"));
        for (var level : List.of(clean, fewest)) assertEquals(log.flows.size(), (int) level.get("coveredFlows") + (int) level.get("leftOutFlows"));
        var replay = (Map<?, ?>) answer.get("replay");
        var cleanReplay = (Map<?, ?>) clean.get("replay"); var fewestReplay = (Map<?, ?>) fewest.get("replay");
        assertEquals(62, cleanReplay.get("learnedDays")); assertEquals(replay.get("replayedCount"), cleanReplay.get("replayedCount"));
        assertTrue((long) cleanReplay.get("cut") >= (long) replay.get("exactCut"), cleanReplay.toString());
        assertTrue((long) fewestReplay.get("cut") <= (long) replay.get("practicalCut"), fewestReplay.toString());
    }

    /** {@code source} reaches this many servers on this many ports on one day. */
    private static Log scan(Log log, String source, int servers, int ports, int day) {
        for (int i = 0; i < Math.max(servers, ports); i++) log.row(ip(source), SERVERS + i % servers, 1000 + i % ports, day, 20);
        return log;
    }

    @Test void aScanningSourceLosesOnlyWhatItDidOnItsScanDays() {
        var log = scan(other(9), "192.0.2.1", 50, 1, 4).steady(ip("192.0.2.1"), TARGET, 443, 0, 9).row(ip("192.0.2.1"), SERVERS, 1000, 6, 20);
        var answer = log.run();
        var finding = finding(answer, "SCANNING_SOURCE:192.0.2.1");
        assertEquals("SCANNING_SOURCE", finding.get("kind")); assertEquals(true, finding.get("applied")); assertEquals("LEFT_OUT", finding.get("effect"));
        assertEquals(List.of("192.0.2.1"), finding.get("values"));
        // The relation also seen on day 6 and the one to another server every day stay.
        assertEquals(49L, finding.get("distinctFlows")); assertEquals(49 * 20L, finding.get("flowCount")); assertEquals(1, finding.get("daysSeen"));
        assertEquals("2026-01-05", finding.get("scanDay")); assertEquals(51, finding.get("scanDestinations")); assertEquals(2, finding.get("scanPorts"));
        assertEquals(49, answer.get("leftOutFlows"));
        assertTrue(answer.get("rules").toString().contains("203.0.113.10"));
    }

    @Test void aScanNeedsFiftyServersOrFiftyPortsOnOneDay() {
        assertNull(finding(scan(other(2), "192.0.2.1", 49, 49, 0).run(), "SCANNING_SOURCE:192.0.2.1"));
        var ports = finding(scan(other(2), "192.0.2.1", 3, 50, 0).run(), "SCANNING_SOURCE:192.0.2.1");
        assertEquals(3, ports.get("scanDestinations")); assertEquals(50, ports.get("scanPorts"));
        // Fifty servers, but never on one day.
        var spread = scan(other(2), "192.0.2.1", 25, 1, 0);
        for (int i = 25; i < 50; i++) spread.row(ip("192.0.2.1"), SERVERS + i, 1000, 1, 20);
        assertNull(finding(spread.run(), "SCANNING_SOURCE:192.0.2.1"));
    }

    @Test void oneScanningSourceIsSwitchedOffOnItsOwnOrWithItsKind() {
        var log = scan(scan(other(2), "192.0.2.1", 50, 1, 0), "192.0.2.2", 1, 50, 1);
        var both = log.run();
        assertEquals(100, both.get("leftOutFlows"));
        for (var level : list(both, "levels")) assertEquals(100, level.get("leftOutFlows"));

        log.off.add("SCANNING_SOURCE:192.0.2.1");
        var one = log.run();
        assertEquals(false, finding(one, "SCANNING_SOURCE:192.0.2.1").get("applied"));
        assertEquals(true, finding(one, "SCANNING_SOURCE:192.0.2.2").get("applied"));
        assertEquals(50, one.get("leftOutFlows"));
        for (var level : list(one, "levels")) {
            assertEquals(50, level.get("leftOutFlows")); assertEquals(51, level.get("coveredFlows"));
            assertTrue(level.get("rules").toString().contains("192.0.2.1]") || level.get("rules").toString().contains("192.0.2.1,"), level.toString());
        }
        assertTrue(one.get("rules").toString().contains("192.0.2.1]") || one.get("rules").toString().contains("192.0.2.1,"), one.toString());
        assertEquals(51, one.get("coveredFlows"));

        log.off.clear();
        log.off.add("SCANNING_SOURCE");
        var all = log.run();
        assertEquals(0, all.get("leftOutFlows"));
        assertEquals(false, finding(all, "SCANNING_SOURCE:192.0.2.2").get("applied"));
    }

    @Test void aLogWithoutTimesGivesNoScanningSource() {
        var log = scan(other(2), "192.0.2.1", 60, 60, 0);
        log.timed = false;
        var answer = log.run();
        assertNull(finding(answer, "SCANNING_SOURCE:192.0.2.1"));
        assertEquals(0, answer.get("leftOutFlows"));
    }

    @Test void aPortSweepIsNamedAndSwitchedOffPerSource() {
        var log = other(2);
        log.allowedPorts = 20;
        for (int port = 1; port <= 10; port++) log.row(ip("192.0.2.1"), TARGET, port, 0, 20).row(ip("192.0.2.2"), TARGET, port, 0, 20);
        log.off.add("PORT_SWEEP:192.0.2.2");
        var answer = log.run();
        assertEquals(true, finding(answer, "PORT_SWEEP:192.0.2.1").get("applied"));
        assertEquals(false, finding(answer, "PORT_SWEEP:192.0.2.2").get("applied"));
        assertNull(finding(answer, "PORT_SWEEP"));
        assertEquals(10, answer.get("leftOutFlows"));
        log.off.add("PORT_SWEEP");
        assertEquals(0, log.run().get("leftOutFlows"));
    }

    @Test void aBadRequestKeyIsRefused() {
        for (var bad : List.of(Map.of("practical", "yes"), Map.of("practicalOff", "RARE_FLOW"), Map.of("practical", "true", "practicalOff", "OTHER"),
                Map.of("practical", "true", "practicalOff", "RARE_FLOW:198.18.0.0/24"))) {
            var mapping = new HashMap<String, String>(bad);
            assertTrue(assertThrows(IllegalArgumentException.class, () -> RuleTighteningPractical.take(mapping, RuleTighteningPractical.Facts.NONE))
                .getMessage().startsWith("CSV_MAPPING: "));
        }
        var ids = new HashMap<>(Map.of("practical", "true", "practicalOff", "PORT_SWEEP:192.0.2.1,SCANNING_SOURCE:192.0.2.2,SCANNING_SOURCE"));
        assertEquals(Set.of("PORT_SWEEP:192.0.2.1", "SCANNING_SOURCE:192.0.2.2", "SCANNING_SOURCE"),
            RuleTighteningPractical.take(ids, RuleTighteningPractical.Facts.NONE).off());

        var mapping = new HashMap<>(Map.of("practical", "true", "practicalOff", "RARE_FLOW,CHANGING_ADDRESSES:198.18.0.0/24", "source", "src"));
        var options = RuleTighteningPractical.take(mapping, RuleTighteningPractical.Facts.NONE);
        assertEquals(Set.of("RARE_FLOW", "CHANGING_ADDRESSES:198.18.0.0/24"), options.off());
        assertEquals(Set.of("source"), mapping.keySet());
        assertNull(RuleTighteningPractical.take(mapping, RuleTighteningPractical.Facts.NONE));
    }

    @Test void theAnswerWithoutTheKeyOnlyGainsDaysSeen() throws Exception {
        var plain = run(broad(), FOUR);
        var both = new LinkedHashMap<>(RuleTighteningAnalysis.analyze(broad(), csv(HEADER + FOUR), mapping(), "r1", TWO_DAYS,
            new RuleTighteningPractical.Options(RuleTighteningPractical.Facts.NONE, Set.of())));
        assertFalse(plain.containsKey("practical"));
        @SuppressWarnings("unchecked") var practical = (Map<String, Object>) both.remove("practical");
        assertEquals(plain, both);
        assertEquals(2, list(plain, "proposedRules").get(0).get("daysSeen"));
        assertEquals(4, practical.get("coveredFlows"));
    }
}
