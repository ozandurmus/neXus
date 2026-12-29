package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** The plain tables of a path comparison's summary. Synthetic names and documentation addresses only. */
class PathNextReadLinesTest {

    @Test
    void bothListsBecomePlainTables() {
        String body = """
                {"summary":{
                  "whatToReadNext":{"pairs":3,"pairsNotRecorded":1,"pairsBehindAnUnreadDevice":2,"rows":[
                    {"lastNode":{"kind":"FIREWALL","name":"FW-TANGO-04","context":"physical"},"nextHop":"192.0.2.6",
                     "known":"DEVICE","pairs":2,"devices":[{"deviceId":"dev-sw","name":"SW-BRAVO-02",
                     "vendor":"cisco_nxos","routesRead":false,"notReadReason":"NO_INVENTORY_READ","lastJobReason":null}]}]},
                  "oldPolicies":{"pairs":1,"pairsNotRecorded":0,"rows":[
                    {"unit":{"kind":"FIREWALL","name":"FW-TANGO-04"},"policyId":"policy-synthetic","cause":"OLDER_THAN_LIMIT",
                     "collectedAt":"2026-11-04T05:00:00Z","ageSeconds":90000,"limitSeconds":86400,"pairs":1}]}}}
                """;

        List<String> lines = PathTopologyCli.nextReadLines(body);

        assertTrue(lines.contains("Reading the routes of these devices would let Overwatch continue 2 pairs "
                + "(a pair may then stop at the next hop)."), lines.toString());
        assertTrue(lines.contains("2 | FIREWALL FW-TANGO-04 | physical | 192.0.2.6 | device SW-BRAVO-02 "
                + "(cisco_nxos, not read: NO_INVENTORY_READ)"), lines.toString());
        assertTrue(lines.contains("1 | FIREWALL FW-TANGO-04 | policy-synthetic | older than the limit | "
                + "2026-11-04T05:00:00Z | 25.0 h | 24.0 h"), lines.toString());
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("1 pairs are not in this table")), lines.toString());
    }

    @Test
    void theStartProblemsBecomeAPlainTable() {
        String body = """
                {"summary":{"startProblems":{"pairs":4,"pairsNotRecorded":1,"rows":[
                  {"sourceNetwork":"198.51.100.0/26","networkKnown":true,"cause":"SEVERAL_UNITS_BEHIND","mapReasons":[],
                   "candidates":[{"kind":"FIREWALL","name":"FW-TANGO-04","deviceId":"dev-t04","context":"physical"},
                                 {"kind":"SWITCH","name":null,"deviceId":"dev-sw","context":"VRF-A"}],"pairs":2},
                  {"sourceNetwork":"192.0.2.77","networkKnown":false,"cause":"NOT_IN_A_STORED_NETWORK",
                   "mapReasons":["TUNNEL_WITHOUT_ADDRESS"],"candidates":[],"pairs":1}]}}}
                """;

        List<String> lines = PathTopologyCli.nextReadLines(body);

        assertTrue(lines.contains("Start not found: 4 pairs have no start or several."), lines.toString());
        assertTrue(lines.contains("2 | 198.51.100.0/26 | behind several units | - | FIREWALL FW-TANGO-04 (context "
                + "physical); SWITCH dev-sw (context VRF-A)"), lines.toString());
        assertTrue(lines.contains("1 | 192.0.2.77 (one address, no network known) | in no stored network | "
                + "TUNNEL_WITHOUT_ADDRESS | -"), lines.toString());
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("1 pairs are not in this table")), lines.toString());
    }

    @Test
    void anAnswerWithoutTheListsGivesNoLine() {
        assertEquals(List.of(), PathTopologyCli.nextReadLines("{\"summary\":{\"pairs\":0}}"));
    }
}
