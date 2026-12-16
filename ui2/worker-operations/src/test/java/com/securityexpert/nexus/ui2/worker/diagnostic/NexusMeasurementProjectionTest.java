package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind;

/**
 * The sanitized Nexus measurement projection (gate proposal section 3) over synthetic NX-OS answers only (FW-TANGO-04 style
 * names, 192.0.2.x / 198.51.100.x addresses, generated serial-shaped tokens). The property test plants canary values in random
 * answers and proves no value ever reaches the projection.
 */
class NexusMeasurementProjectionTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    static StreamedInteractiveResult completed(String text, int pages) {
        long lines = text.isEmpty() ? 0 : text.split("\n", -1).length;
        return new StreamedInteractiveResult(Kind.COMPLETED, lines, text.getBytes(StandardCharsets.UTF_8).length + lines, pages);
    }

    static String render(Map<String, Object> projection) throws Exception {
        return JSON.writeValueAsString(projection);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> json(Map<String, Object> projection) {
        return (Map<String, Object>) projection.get("json");
    }

    /** A serial-shaped synthetic token, built at runtime (never a literal that looks like a real value). */
    static String token(Random random, String prefix) {
        StringBuilder out = new StringBuilder(prefix);
        for (int i = 0; i < 8; i++) out.append((char) ('A' + random.nextInt(26)));
        return out.append(random.nextInt(10_000)).toString();
    }

    // ------------------------------------------------------------------ property: no value leaves

    @Test
    void noPlantedValueEverReachesTheProjection() throws Exception {
        Random random = new Random(20261216L);
        List<String> keys = List.of("vrf_name", "vrf-id", "vrf_state", "intf-name", "prefix", "ip-addr", "proc_board_id",
                "host_name", "chassis_id", "serialnum", "name", "desc", "role", "state", "vip", "priority", "rmap");
        for (int iteration = 0; iteration < 400; iteration++) {
            List<String> canaries = new ArrayList<>();
            Row row = Row.values()[random.nextInt(Row.values().length)];
            StringBuilder text = new StringBuilder();
            if (row.json()) {
                Map<String, Object> root = new java.util.LinkedHashMap<>();
                List<Map<String, Object>> rows = new ArrayList<>();
                int count = 1 + random.nextInt(5);
                for (int r = 0; r < count; r++) {
                    Map<String, Object> entry = new java.util.LinkedHashMap<>();
                    for (int k = 0; k < 4; k++) {
                        String value = switch (random.nextInt(4)) {
                            case 0 -> token(random, "CANARY");
                            case 1 -> "FW-TANGO-" + (10 + random.nextInt(89)) + "-" + token(random, "C");
                            case 2 -> "192.0.2." + random.nextInt(255) + "/" + (8 + random.nextInt(24)) + "-" + token(random, "C");
                            default -> "198.51.100." + random.nextInt(255) + " " + token(random, "C");
                        };
                        canaries.add(value);
                        entry.put(keys.get(random.nextInt(keys.size())), value);
                    }
                    // A key of non-identifier shape (an address, an interface) is counted, never named.
                    String oddKey = "Ethernet1/" + random.nextInt(48) + "." + token(random, "CANARYKEY");
                    canaries.add(oddKey);
                    entry.put(oddKey, random.nextInt(1000));
                    rows.add(entry);
                }
                root.put("TABLE_synthetic", Map.of("ROW_synthetic", rows));
                String serial = token(random, "CANARYSERIAL");
                canaries.add(serial);
                root.put("proc_board_id", serial);
                text.append(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(root));
            } else {
                for (int l = 0; l < 1 + random.nextInt(6); l++) {
                    String vip = "192.0.2." + random.nextInt(255);
                    String intf = "Vlan" + random.nextInt(4000) + token(random, "CANARYVLAN");
                    canaries.add(vip);
                    canaries.add(intf);
                    text.append(intf).append("  ").append(random.nextInt(255)).append("  110 P Active  local  ")
                            .append("198.51.100.").append(random.nextInt(255)).append("  ").append(vip).append('\n');
                }
            }
            String answer = text.toString().strip();
            Map<String, Object> projection = NexusMeasurementProjection.project(row, completed(answer, random.nextInt(3)), answer,
                    random.nextInt(5000), Optional.of(NexusMeasurementProjection.sha256(token(random, "X"))));
            String rendered = render(projection);
            for (String canary : canaries) assertFalse(rendered.contains(canary), "iteration " + iteration + " leaked a value");
            assertFalse(rendered.contains("192.0.2."), "no address");
            assertFalse(rendered.contains("198.51.100."), "no address");
            assertFalse(rendered.contains("FW-TANGO"), "no host name");
            assertFalse(rendered.contains("CANARY"), "no planted value");
            for (String rawKey : List.of("entry", "logs", "lines", "messages", "opaque", "raw"))
                assertFalse(projection.containsKey(rawKey), "V151 refuses the raw-body key " + rawKey);
        }
    }

    // ------------------------------------------------------------------ JSON: key names and table rows only

    @Test
    void jsonRowsGiveKeyNamesAndTableRowCountsNeverValues() throws Exception {
        String answer = "{\"TABLE_vrf\": {\"ROW_vrf\": [{\"vrf_name\": \"default\", \"vrf_id\": 1, \"TABLE_addrf\": {\"ROW_addrf\": "
                + "{\"addrf\": \"ipv4\"}}}, {\"vrf_name\": \"FW-TANGO-04-ctx\", \"vrf_id\": 2, \"TABLE_addrf\": {\"ROW_addrf\": "
                + "[{\"addrf\": \"ipv4\"}, {\"addrf\": \"ipv6\"}]}}, {\"vrf_name\": \"management\", \"vrf_id\": 3}]}}";
        Map<String, Object> projection = NexusMeasurementProjection.project(Row.N4, completed(answer, 0), answer, 42, Optional.empty());
        assertEquals("MEASURED", projection.get("status"));
        assertEquals("OK", projection.get("outcome"));
        assertEquals("MEASURED", projection.get("rowState"));
        assertEquals(42L, projection.get("elapsedMs"));
        assertEquals("LT_4_KIB", projection.get("sizeBucket"));
        assertEquals(1L, projection.get("lineCount"));
        assertEquals(0, projection.get("pagerPrompts"));
        assertEquals(List.of("ROW_addrf", "ROW_vrf", "TABLE_addrf", "TABLE_vrf", "addrf", "vrf_id", "vrf_name"),
                json(projection).get("keyNames"));
        assertEquals(Map.of("TABLE_vrf", 3L, "TABLE_addrf", 3L), json(projection).get("tableRowCounts"));
        assertEquals(0, json(projection).get("keyNamesNotListed"));
        String rendered = render(projection);
        for (String value : List.of("default", "FW-TANGO-04", "management", "ipv4", "ipv6")) assertFalse(rendered.contains(value), value);
        assertFalse(projection.containsKey("identity"), "N4 is not an identity row");
    }

    @Test
    void anyAuthKeyPassOrSecretWithdrawsTheRow() throws Exception {
        // The JSON HSRP form carries authentication data (gate proposal N7, S-10): a key name is enough.
        String hsrpJson = "{\"TABLE_grp_detail\": {\"ROW_grp_detail\": {\"sh_if_index\": \"Vlan10\", \"sh_authentication_data\": \""
                + "synthetic" + "\"}}}";
        Map<String, Object> projection = NexusMeasurementProjection.project(Row.N8, completed(hsrpJson, 0), hsrpJson, 1,
                Optional.empty());
        assertEquals("WITHDRAWN", projection.get("rowState"));
        assertEquals(Map.of("auth", true, "key", false, "pass", false, "secret", false), projection.get("secretPresence"));

        String text = "Vlan10  10  110 P Active  local  198.51.100.2  192.0.2.1\n  Authentication text, " + "key" + "-string set";
        projection = NexusMeasurementProjection.project(Row.N7, completed(text, 0), text, 1, Optional.empty());
        assertEquals("WITHDRAWN", projection.get("rowState"));
        assertEquals(Map.of("auth", true, "key", true, "pass", false, "secret", false), projection.get("secretPresence"));
        assertFalse(render(projection).contains("192.0.2.1"));

        for (String word : List.of("pass" + "word", "PASS" + "PHRASE", "Secret", "AUTH")) {
            String answer = "{\"" + "x_" + word.toLowerCase() + "\": 1}";
            projection = NexusMeasurementProjection.project(Row.N10, completed(answer, 0), answer, 1, Optional.empty());
            assertEquals("WITHDRAWN", projection.get("rowState"), word);
        }
        String clean = "{\"TABLE_cfcFeatureCtrlTable\": {\"ROW_cfcFeatureCtrlTable\": [{\"cfcFeatureCtrlName2\": \"hsrp_engine\", "
                + "\"cfcFeatureCtrlOpStatus2\": \"enabled\"}]}}";
        projection = NexusMeasurementProjection.project(Row.N10, completed(clean, 0), clean, 1, Optional.empty());
        assertEquals("MEASURED", projection.get("rowState"));
        assertEquals(Map.of("auth", false, "key", false, "pass", false, "secret", false), projection.get("secretPresence"));
    }

    // ------------------------------------------------------------------ outcomes

    @Test
    void outcomeClasses() {
        assertEquals("TIMEOUT", NexusMeasurementProjection.project(Row.N6, new StreamedInteractiveResult(Kind.TIMED_OUT, 12, 900, 2),
                "partial", 120_000, Optional.empty()).get("outcome"));
        assertEquals("REFUSED", NexusMeasurementProjection.project(Row.N3, new StreamedInteractiveResult(Kind.CLI_ERROR, 1, 40, 0),
                "% Invalid command at '^' marker.", 5, Optional.empty()).get("outcome"));
        assertEquals("NOT_JSON", NexusMeasurementProjection.project(Row.N14, completed("ACL summary text", 0), "ACL summary text", 5,
                Optional.empty()).get("outcome"));
        assertEquals("NOT_JSON", NexusMeasurementProjection.project(Row.N14, completed("{\"a\": 1} trailing", 0),
                "{\"a\": 1} trailing", 5, Optional.empty()).get("outcome"), "one JSON value, nothing after it");
        assertEquals("NOT_JSON", NexusMeasurementProjection.project(Row.N14, completed("", 0), "", 5, Optional.empty()).get("outcome"));
        assertEquals("ERROR_TEXT", NexusMeasurementProjection.project(Row.N8, completed("% Feature not enabled", 0),
                "% Feature not enabled", 5, Optional.empty()).get("outcome"));
        assertEquals("ERROR_TEXT", NexusMeasurementProjection.project(Row.N7, completed("Error: synthetic", 0), "Error: synthetic", 5,
                Optional.empty()).get("outcome"));
        assertEquals("OK", NexusMeasurementProjection.project(Row.N7, completed("Vlan10  10  110 P Active", 0),
                "Vlan10  10  110 P Active", 5, Optional.empty()).get("outcome"), "N7 is a text row");
        for (Kind lost : List.of(Kind.SESSION_LOST, Kind.SINK_ABORTED, Kind.NOT_SENT)) {
            assertEquals("CHANNEL_FAILED", NexusMeasurementProjection.project(Row.N1, new StreamedInteractiveResult(lost, 0, 0, 0), "",
                    5, Optional.empty()).get("outcome"), lost.name());
        }
        Map<String, Object> notSent = NexusMeasurementProjection.notSent(Row.N2, "CONNECTION_FAILED");
        assertEquals("UNKNOWN", notSent.get("status"));
        assertEquals("NOT_SENT", notSent.get("rowState"));
        assertEquals(false, notSent.get("commandSent"));
    }

    @Test
    void sizeBucketsAndPagerPrompts() {
        assertEquals("LT_4_KIB", NexusMeasurementProjection.sizeBucket(4095));
        assertEquals("LT_64_KIB", NexusMeasurementProjection.sizeBucket(4096));
        assertEquals("LT_1_MIB", NexusMeasurementProjection.sizeBucket(64 * 1024));
        assertEquals("GE_1_MIB", NexusMeasurementProjection.sizeBucket(1024 * 1024));
        Map<String, Object> projection = NexusMeasurementProjection.project(Row.N6,
                new StreamedInteractiveResult(Kind.COMPLETED, 5000, 2_000_000, 208), "{}", 9_000, Optional.empty());
        assertEquals(208, projection.get("pagerPrompts"));
        assertEquals(5000L, projection.get("lineCount"));
        assertEquals("GE_1_MIB", projection.get("sizeBucket"));
    }

    // ------------------------------------------------------------------ identity rows

    @Test
    void identityRowsReportTheRelationshipNeverTheValue() throws Exception {
        String serial = token(new Random(7), "SYNTH");
        String version = "{\"host_name\": \"FW-TANGO-04\", \"proc_board_id\": \" " + serial + " \", \"chassis_id\": \"Nexus9000 C93180YC-EX chassis\"}";
        String digest = NexusMeasurementProjection.sha256(serial);
        Map<String, Object> match = NexusMeasurementProjection.project(Row.N1, completed(version, 0), version, 3, Optional.of(digest));
        assertEquals("MATCH", match.get("identity"), "whitespace trimmed on both sides, nothing else");
        assertFalse(render(match).contains(serial));
        assertFalse(render(match).contains(digest), "not even the digest");
        assertEquals("MISMATCH", NexusMeasurementProjection.project(Row.N1, completed(version, 0), version, 3,
                Optional.of(NexusMeasurementProjection.sha256(serial.toLowerCase()))).get("identity"), "no case folding");
        assertEquals("NOT_EVALUABLE", NexusMeasurementProjection.project(Row.N1, completed(version, 0), version, 3,
                Optional.empty()).get("identity"), "no locally supplied value");
        String noBoard = "{\"host_name\": \"FW-TANGO-04\"}";
        assertEquals("MISSING", NexusMeasurementProjection.project(Row.N1, completed(noBoard, 0), noBoard, 3,
                Optional.of(digest)).get("identity"));
        assertEquals("NOT_EVALUABLE", NexusMeasurementProjection.project(Row.N1, new StreamedInteractiveResult(Kind.TIMED_OUT, 0, 0, 0),
                null, 3, Optional.of(digest)).get("identity"));

        String inventory = "{\"TABLE_inv\": {\"ROW_inv\": [{\"name\": \"Chassis\", \"desc\": \"Nexus9000 chassis\", \"productid\": "
                + "\"N9K-SYNTH\", \"serialnum\": \"" + serial + "\"}, {\"name\": \"Slot 1\", \"serialnum\": \""
                + token(new Random(8), "SYNTH") + "\"}]}}";
        Map<String, Object> chassis = NexusMeasurementProjection.project(Row.N2, completed(inventory, 0), inventory, 3, Optional.of(digest));
        assertEquals("MATCH", chassis.get("identity"));
        assertEquals(Map.of("TABLE_inv", 2L), json(chassis).get("tableRowCounts"));
        assertFalse(render(chassis).contains(serial));
        String noChassis = "{\"TABLE_inv\": {\"ROW_inv\": {\"name\": \"Slot 1\", \"serialnum\": \"" + serial + "\"}}}";
        assertEquals("MISSING", NexusMeasurementProjection.project(Row.N2, completed(noChassis, 0), noChassis, 3,
                Optional.of(digest)).get("identity"), "a module serial is never taken for the chassis");
    }
}
