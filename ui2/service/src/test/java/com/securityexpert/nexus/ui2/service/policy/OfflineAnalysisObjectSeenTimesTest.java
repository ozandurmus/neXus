package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

/** Rule object usage contract section 5 / step 2: every USED object carries the first and last time it carried traffic, when the export has times. */
class OfflineAnalysisObjectSeenTimesTest {
    static final Map<String, String> TIMED = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "count", "n", "time", "t");
    static final String HEADER = "src,dst,port,proto,n,t\n";
    static Map<String, Object> timed(PolicySnapshot snapshot, String rows) throws Exception {
        return OfflineAnalysis.analyze(snapshot, csv(HEADER + rows), TIMED, "r1");
    }
    static PolicyObject host(String id, String address) { return object(id, "address", "ipv4-address: " + address); }
    static PolicySnapshot groupSnapshot() {
        var objects = objects(); objects.put("hostA", host("hostA", "192.0.2.8")); objects.put("hostB", host("hostB", "192.0.2.10"));
        objects.put("pair", new PolicyObject("pair", "OBJ-PAIR", "group", List.of("hostA", "hostB"), List.of(), "RESOLVED"));
        return withObjects(pan(rule3("r1", "u1", cell("pair"), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects);
    }
    static String seen(Map<String, Object> e, String key) { return (String) e.get(key); }

    @Test void twoHostsOfOneGroupCarryTheirOwnAndTheGroupsMinAndMax() throws Exception {
        var result = timed(groupSnapshot(),
            "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-02T10:00:00Z\n"
            + "192.0.2.8,198.51.100.8,443,tcp,2,2026-10-05T10:00:00Z\n"
            + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-03T10:00:00Z\n"
            + "192.0.2.10,198.51.100.8,443,tcp,1,2026-10-04T10:00:00Z\n"
            + "192.0.2.10,198.51.100.8,443,tcp,1,2026-10-09T10:00:00Z\n"
            + "192.0.2.10,198.51.100.8,443,tcp,1,2026-10-06T10:00:00Z\n"
            // Given to the other rule (port 80 is not in r1), set aside (invalid time) and unattributed (IPv6): none of them moves a time.
            + "192.0.2.8,198.51.100.8,80,tcp,1,2026-09-01T00:00:00Z\n"
            + "192.0.2.10,198.51.100.8,443,tcp,1,not-a-time\n"
            + "2001:db8::8,198.51.100.8,443,tcp,1,2026-09-02T00:00:00Z\n"
            + "192.0.2.8,198.51.100.8,80,tcp,1,2026-11-01T00:00:00Z\n");
        var usage = usage(result);
        assertEquals("2026-10-02T10:00:00Z", seen(entry(usage, "source", "hostA"), "firstSeen"));
        assertEquals("2026-10-05T10:00:00Z", seen(entry(usage, "source", "hostA"), "lastSeen"));
        assertEquals("2026-10-04T10:00:00Z", seen(entry(usage, "source", "hostB"), "firstSeen"));
        assertEquals("2026-10-09T10:00:00Z", seen(entry(usage, "source", "hostB"), "lastSeen"));
        assertEquals("2026-10-02T10:00:00Z", seen(entry(usage, "source", "pair"), "firstSeen"));
        assertEquals("2026-10-09T10:00:00Z", seen(entry(usage, "source", "pair"), "lastSeen"));
        assertEquals(7L, entry(usage, "source", "pair").get("flowCount"));
        // The service object saw every attributed row; the rule itself keeps its own bounds.
        assertEquals("2026-10-02T10:00:00Z", seen(entry(usage, "service", "port"), "firstSeen"));
        assertEquals("2026-10-09T10:00:00Z", seen(entry(usage, "service", "port"), "lastSeen"));
        var rule = rules(result).get(0);
        assertEquals("2026-10-02T10:00:00Z", rule.get("firstTime")); assertEquals("2026-10-09T10:00:00Z", rule.get("lastTime"));
        assertEquals(List.of("dimension", "objectId", "name", "parentId", "depth", "state", "flowCount", "reason", "firstSeen", "lastSeen"),
            List.copyOf(entry(usage, "source", "hostA").keySet()));
        assertEquals("NOT_AUDITABLE", entry(usage, "destination", "any").get("state")); assertFalse(entry(usage, "destination", "any").containsKey("firstSeen"));
    }

    @Test void withoutATimeColumnUsedEntriesCarryNoTimesAndTheRuleBehavesAsBefore() throws Exception {
        var result = one(groupSnapshot(), "r1", "192.0.2.8,198.51.100.8,443,tcp,3\n192.0.2.10,198.51.100.8,443,tcp,1\n");
        for (var e : usage(result)) { assertFalse(e.containsKey("firstSeen"), e.toString()); assertFalse(e.containsKey("lastSeen"), e.toString()); }
        assertEquals("USED", entry(usage(result), "source", "pair").get("state"));
        assertEquals("", rules(result).get(0).get("firstTime")); assertEquals("", rules(result).get(0).get("lastTime"));
        assertEquals("", result.get("periodStart"));
    }

    @Test void aMixedFileGivesTimesOnlyToObjectsWhoseRowsHadATime() throws Exception {
        // The time column is mapped but empty for the rows of hostB: a row without a value is an invalid row, so hostB is simply not seen.
        var result = timed(groupSnapshot(), "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-02T10:00:00Z\n192.0.2.10,198.51.100.8,443,tcp,1,\n");
        var usage = usage(result);
        assertEquals("USED", entry(usage, "source", "hostA").get("state")); assertNotNull(entry(usage, "source", "hostA").get("firstSeen"));
        assertEquals("NOT_SEEN", entry(usage, "source", "hostB").get("state")); assertFalse(entry(usage, "source", "hostB").containsKey("firstSeen"));
    }

    @Test void rowsGivenByTheLogsRuleColumnUpdateTimesIncludingARowTheEngineCouldNotDecide() throws Exception {
        var mapping = new HashMap<>(TIMED); mapping.put("rule", "rule");
        var objects = objects(); objects.put("hostA", host("hostA", "192.0.2.8"));
        // rx comes first and names an object that does not exist, so the lookup engine cannot decide a row for hostA.
        var snapshot = withObjects(pan(rule3("rx", "ux", cell("missing"), cell("any"), cell("any")), rule3("r1", "u1", cell("hostA"), cell("any"), cell("port"))), objects);
        String rows = "src,dst,port,proto,n,t,rule\n"
            + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-04T00:00:00Z,r1\n"
            + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-02T00:00:00Z,r1\n"
            + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-01T00:00:00Z,rx\n"      // the log gives it to another rule
            + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-09T00:00:00Z,\n";      // no answer: the engine is undecided, nothing is attributed
        var result = OfflineAnalysis.analyze(snapshot, csv(rows), mapping, "r1");
        var usage = usage(result);
        assertEquals("USED", entry(usage, "source", "hostA").get("state")); assertEquals(2L, entry(usage, "source", "hostA").get("flowCount"));
        assertEquals("2026-10-02T00:00:00Z", seen(entry(usage, "source", "hostA"), "firstSeen"));
        assertEquals("2026-10-04T00:00:00Z", seen(entry(usage, "source", "hostA"), "lastSeen"));
    }

    @Test void objectsThatAreNotUsedNeverCarryTimes() throws Exception {
        var objects = objects(); objects.put("hostA", host("hostA", "192.0.2.8")); objects.put("hostB", host("hostB", "192.0.2.10"));
        objects.put("pair", new PolicyObject("pair", "OBJ-PAIR", "group", List.of("hostA", "hostB"), List.of(), "RESOLVED"));
        objects.put("loop", new PolicyObject("loop", "OBJ-LOOP", "group", List.of("loop"), List.of(), "RESOLVED"));
        String rows = "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-02T10:00:00Z\n";
        // NOT_SEEN: hostB is in the rule but carried nothing.
        var notSeen = usage(timed(withObjects(pan(rule3("r1", "u1", cell("pair"), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects), rows));
        assertEquals("NOT_SEEN", entry(notSeen, "source", "hostB").get("state")); assertFalse(entry(notSeen, "source", "hostB").containsKey("firstSeen"));
        assertFalse(entry(notSeen, "source", "hostB").containsKey("lastSeen"));
        // NOT_AUDITABLE (negated cell) and UNKNOWN (group cycle) entries.
        var negated = usage(timed(withObjects(pan(rule3("r1", "u1", new Cell(List.of("pair"), true), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects), rows));
        for (String id : List.of("pair", "hostA", "hostB")) {
            assertEquals("NOT_AUDITABLE", entry(negated, "source", id).get("state"));
            assertFalse(entry(negated, "source", id).containsKey("firstSeen")); assertFalse(entry(negated, "source", id).containsKey("lastSeen"));
        }
        var cycle = usage(timed(withObjects(pan(rule3("r1", "u1", cell("loop"), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects), rows));
        assertTrue(cycle.stream().anyMatch(e -> e.get("state").equals("UNKNOWN")));
        for (var e : cycle) if (!e.get("state").equals("USED")) { assertFalse(e.containsKey("firstSeen"), e.toString()); assertFalse(e.containsKey("lastSeen"), e.toString()); }
        // UNKNOWN: incomplete snapshot collection.
        var base = groupSnapshot();
        var failed = new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(new PolicySnapshot.CollectionFailure("layer", "reason", "name", 0, null)));
        for (var e : usage(timed(failed, rows))) { assertEquals("UNKNOWN", e.get("state")); assertFalse(e.containsKey("firstSeen")); assertFalse(e.containsKey("lastSeen")); }
    }

    @Test void epochSecondsEpochMillisecondsAndIsoGiveTheSameInstants() throws Exception {
        Instant at = Instant.ofEpochSecond(1_760_000_000L);
        var forms = List.of("1760000000", "1760000000000", at.toString());
        List<List<String>> seen = new ArrayList<>();
        for (String form : forms) {
            var e = entry(usage(timed(groupSnapshot(), "192.0.2.8,198.51.100.8,443,tcp,1," + form + "\n")), "source", "hostA");
            seen.add(List.of((String) e.get("firstSeen"), (String) e.get("lastSeen")));
        }
        assertEquals(List.of(at.toString(), at.toString()), seen.get(0)); assertEquals(seen.get(0), seen.get(1)); assertEquals(seen.get(0), seen.get(2));
    }

    @Test void theEarliestPossibleTimeStillCountsAsSeen() throws Exception {
        for (String zero : List.of("0000000000", "1970-01-01T00:00:00Z")) {
            var usage = usage(timed(groupSnapshot(), "192.0.2.8,198.51.100.8,443,tcp,1," + zero + "\n192.0.2.10,198.51.100.8,443,tcp,1,2026-10-04T10:00:00Z\n"));
            assertEquals("1970-01-01T00:00:00Z", seen(entry(usage, "source", "hostA"), "firstSeen"));
            assertEquals("1970-01-01T00:00:00Z", seen(entry(usage, "source", "hostA"), "lastSeen"));
            assertEquals("1970-01-01T00:00:00Z", seen(entry(usage, "source", "pair"), "firstSeen"));
            assertEquals("2026-10-04T10:00:00Z", seen(entry(usage, "source", "pair"), "lastSeen"));
        }
    }

    @Test void wholePolicyResultCarriesNoPerObjectTimes() throws Exception {
        var mapping = new HashMap<>(TIMED);
        var result = OfflineAnalysis.analyze(groupSnapshot(), csv(HEADER + "192.0.2.8,198.51.100.8,443,tcp,1,2026-10-02T10:00:00Z\n"), mapping);
        assertFalse(rules(result).get(0).containsKey("objectUsage")); assertFalse(result.toString().contains("firstSeen"));
    }

    /** Seeded oracle: objects of several shapes (hosts, overlapping /27 networks) against a brute-force min/max over the rows. */
    @Test void seededBruteForceOracleAgreesWithTheSegmentTree() throws Exception {
        for (long seed = 1; seed <= 12; seed++) {
            var random = new Random(seed); var objects = objects(); var refs = new ArrayList<String>(); var lows = new HashMap<String, long[]>();
            for (int i = 0; i < 24; i++) {
                int base = random.nextInt(256);
                if (i % 3 == 0) { int net = random.nextInt(8) * 32; objects.put("n" + i, object("n" + i, "address", "ip-netmask: 192.0.2." + net + "/27")); lows.put("n" + i, new long[]{net, net + 31}); }
                else { objects.put("n" + i, host("n" + i, "192.0.2." + base)); lows.put("n" + i, new long[]{base, base}); }
                refs.add("n" + i);
            }
            var base = withObjects(pan(rule3("r1", "u1", new Cell(refs, false), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects);
            var text = new StringBuilder(); var rows = new ArrayList<long[]>();
            for (int i = 0; i < 400; i++) {
                int last = random.nextInt(256); long second = 1_760_000_000L + random.nextInt(3_000_000);
                text.append("192.0.2.").append(last).append(",198.51.100.8,443,tcp,1,").append(second).append('\n'); rows.add(new long[]{last, second});
            }
            var usage = usage(timed(base, text.toString()));
            for (String id : refs) {
                long lo = lows.get(id)[0], hi = lows.get(id)[1], min = Long.MAX_VALUE, max = Long.MIN_VALUE;
                for (var row : rows) {
                    boolean inRule = refs.stream().anyMatch(r -> row[0] >= lows.get(r)[0] && row[0] <= lows.get(r)[1]);
                    if (inRule && row[0] >= lo && row[0] <= hi) { min = Math.min(min, row[1]); max = Math.max(max, row[1]); }
                }
                var e = entry(usage, "source", id);
                if (min == Long.MAX_VALUE) { assertEquals("NOT_SEEN", e.get("state")); assertFalse(e.containsKey("firstSeen")); }
                else {
                    assertEquals(Instant.ofEpochSecond(min).toString(), e.get("firstSeen"), "seed " + seed + " " + id);
                    assertEquals(Instant.ofEpochSecond(max).toString(), e.get("lastSeen"), "seed " + seed + " " + id);
                }
            }
        }
    }

    @Test void manyDistinctValuesStayFast() throws Exception {
        var objects = objects(); var members = new ArrayList<String>();
        for (int i = 0; i < 2000; i++) { objects.put("m" + i, host("m" + i, "198.51." + (i / 256) + "." + (i % 256))); members.add("m" + i); }
        objects.put("big", new PolicyObject("big", "OBJ-BIG", "group", members, List.of(), "RESOLVED"));
        var base = withObjects(pan(rule3("r1", "u1", cell("big"), cell("any"), cell("port")), rule("r2", "any", "any", "deny", true)), objects);
        var text = new StringBuilder();
        for (int i = 0; i < 2000; i++) text.append("198.51.").append(i / 256).append('.').append(i % 256).append(",198.51.100.8,443,tcp,1,").append(1_760_000_000L + i).append('\n');
        long started = System.nanoTime();
        var usage = usage(timed(base, text.toString()));
        assertTrue((System.nanoTime() - started) / 1_000_000 < 20_000);
        assertEquals(Instant.ofEpochSecond(1_760_000_000L).toString(), entry(usage, "source", "big").get("firstSeen"));
        assertEquals(Instant.ofEpochSecond(1_760_001_999L).toString(), entry(usage, "source", "big").get("lastSeen"));
    }
}
