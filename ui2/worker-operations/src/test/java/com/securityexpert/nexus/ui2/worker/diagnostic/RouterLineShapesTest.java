package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterSizeCounts;

/** The line shapes and the size counts of the router trial, on synthetic answers only. */
class RouterLineShapesTest {

    private static String shape(String line) {
        return RouterLineShapes.shape(line, false);
    }

    @Test
    void wordsNotOnTheListNumbersAddressesTimesAndInterfaceNamesAreReplacedAndTheLayoutStays() {
        assertEquals("O    <ip/n> [<n>/<n>] via <ip>, <t>, <if>",
                shape("O    198.51.100.0/24 [110/2] via 192.0.2.2, 00:01:02, GigabitEthernet0/0/0/1"));
        assertEquals("S*   <ip/n> [<n>/<n>] via <ip>, <t>", shape("S*   0.0.0.0/0 [1/0] via 192.0.2.254, 1d02h"));
        assertEquals("Codes: C - connected, S - static", shape("Codes: C - connected, S - static"));
        assertEquals("  Secondary address <ip/n>", shape("  Secondary address 2001:db8::1/64"));
        assertEquals("<if> is Up, line protocol is Down", shape("Bundle-Ether10.100 is Up, line protocol is Down"));
        assertEquals("<w> <w> <w>", shape("FW-TANGO-04 SYNTHSER0001 Überraschung"));
    }

    @Test
    void aNameWhereCiscoPrintsOneIsReplacedAlsoWhenItIsAListedWord() {
        assertEquals("VRF: <w>", shape("VRF: Internet"));
        assertEquals("Routing Table: <w>", shape("Routing Table: Backup"));
        assertEquals("(nexthop in vrf <w>)", shape("(nexthop in vrf Active)"));
        assertEquals("(nexthop in vrf default)", shape("(nexthop in vrf default)"));
        assertEquals("  Vrf is <w> (vrfid <w>)", shape("  Vrf is Standby (vrfid 0x60000000)"));
        assertEquals("  Outgoing access list is <w>", shape("  Outgoing access list is Internet"));
        assertEquals("  Inbound access list is not set", shape("  Inbound access list is not set"));
        assertEquals("<w> uptime is <n> week", shape("Backup uptime is 1 week"));
        assertEquals("NAME: \"<w> <n>/<w>\", DESCR: \"<w> <w>\"", shape("NAME: \"module 0/RSP0\", DESCR: \"Active Backup\""));
        assertEquals("  <w>                           <not set>",
                RouterLineShapes.shape("  Backup                           <not set>", true));
        assertEquals("  Name                             Default RD            Protocols   Interfaces", RouterLineShapes.shape(
                "  Name                             Default RD            Protocols   Interfaces", true));
    }

    @Test
    void nothingOfTheNamesAddressesAndSerialsOfAnyAnswerIsLeft() {
        Map<String, String> answers = RouterTrialSamples.answers();
        for (Row row : Row.values()) {
            String answer = answers.get(row.literal());
            var shapes = RouterLineShapes.of(row, answer.lines().toList());
            assertFalse(shapes.withheld(), row.name());
            assertFalse(shapes.shapes().isEmpty(), row.name());
            String stored = shapes.shapes().toString();
            for (String never : RouterTrialSamples.NEVER_STORED) {
                assertFalse(stored.contains(never), row.name() + " keeps " + never);
            }
            for (String never : List.of("CUST", "ACL-", "Überraschung")) assertFalse(stored.contains(never), row.name() + " " + never);
        }
    }

    @Test
    void aLineThatLooksLikeASecretWithholdsEveryShapeOfTheRow() {
        String value = "S" + Long.toHexString(System.nanoTime());
        for (String line : List.of(" " + "pass" + "word 7 " + value, "snmp-server " + "commun" + "ity " + value,
                "enable " + "sec" + "ret 5 " + value, "key 7 " + value)) {
            var shapes = RouterLineShapes.of(Row.IO1, List.of("Cisco IOS Software", line));
            assertTrue(shapes.withheld(), line);
            assertTrue(shapes.shapes().isEmpty(), line);
        }
    }

    @Test
    void atMostFortyDistinctShapesAreKeptAndEqualOnesAreCounted() {
        var lines = new java.util.ArrayList<String>();
        IntStream.range(0, 50).forEach(i -> lines.add("Total" + " ".repeat(i + 1) + i));
        lines.add("Total " + 7);
        var shapes = RouterLineShapes.of(Row.IO5, lines);
        assertEquals(RouterLineShapes.MAX_SHAPES, shapes.shapes().size());
        assertEquals(2L, shapes.shapes().get(0).get("count"));
        assertEquals(10L, shapes.otherShapeLines());
    }

    @Test
    void theSizeRowsAreCountedAndAnythingElseIsUnreadable() {
        assertEquals(new RouterSizeCounts.Counts(18L, null), count(Row.XR6, RouterTrialSamples.XR_SUMMARY).orElseThrow());
        assertEquals(new RouterSizeCounts.Counts(6L, 2L), count(Row.XR7, RouterTrialSamples.XR_SUMMARY_ALL).orElseThrow());
        assertEquals(new RouterSizeCounts.Counts(5L, null), count(Row.IO5, RouterTrialSamples.IOS_SUMMARY).orElseThrow());
        assertEquals(new RouterSizeCounts.Counts(null, 2L), count(Row.IO3, RouterTrialSamples.IOS_VRF).orElseThrow());

        assertTrue(count(Row.XR6, "Route Source  Routes\nconnected 4").isEmpty(), "no total");
        assertTrue(count(Row.XR6, RouterTrialSamples.XR_SUMMARY_ALL).isEmpty(), "one table expected");
        assertTrue(count(Row.XR7, RouterTrialSamples.XR_SUMMARY_ALL + "\nRoute Source  Routes").isEmpty(), "a table without total");
        assertTrue(count(Row.XR6, "Total 4 1").isEmpty(), "no table header");
        assertTrue(count(Row.IO5, "Route Source Networks Subnets\nTotal many 4").isEmpty(), "not a number");
        assertTrue(count(Row.IO3, "% No VRF is configured").isEmpty(), "no header");
        assertTrue(count(Row.IO3, RouterTrialSamples.IOS_VRF + "\nUnexpected line").isEmpty(), "another layout");
    }

    private static Optional<RouterSizeCounts.Counts> count(Row row, String answer) {
        return RouterSizeCounts.of(row, answer.lines().toList());
    }
}
