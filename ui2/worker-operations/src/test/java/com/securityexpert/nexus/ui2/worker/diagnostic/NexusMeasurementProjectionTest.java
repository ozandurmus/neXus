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
import com.securityexpert.nexus.ui2.worker.transport.ssh.ScriptedShellStream;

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
        assertEquals("EMPTY", NexusMeasurementProjection.project(Row.N14, completed("", 0), "", 5, Optional.empty()).get("outcome"));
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

    // ------------------------------------------------------------------ lines the terminal broke

    private static final int WIDTH = NexusMeasurementProjection.TERMINAL_COLUMNS;
    private static final String VALUE_MARK = "FW-TANGO-04";

    /**
     * One synthetic JSON object of about 70 KB on one line, with the first {@code place} moved so that the break after the
     * first {@code WIDTH} columns falls {@code offset} characters into it.
     */
    static String longJson(String place, int offset) {
        String head = "{\"TABLE_og\":{\"ROW_og\":[{\"pad\":\"";
        String mid = "\"},";
        String pad = "x".repeat(WIDTH - head.length() - mid.length() - offset);
        StringBuilder out = new StringBuilder(head).append(pad).append(mid).append(place);
        while (out.length() < 70_000) out.append(",{\"name\":\"" + VALUE_MARK + " grp\",\"seq\":1234567}");
        return out.append("]}}").toString();
    }

    static String broken(String oneLine) {
        StringBuilder out = new StringBuilder();
        for (int at = 0; at < oneLine.length(); at += WIDTH) {
            if (at > 0) out.append('\n');
            out.append(oneLine, at, Math.min(oneLine.length(), at + WIDTH));
        }
        return out.toString();
    }

    private static Map<String, Object> read(String answer) {
        return NexusMeasurementProjection.project(Row.N10, completed(answer, 0), answer, 5, Optional.empty());
    }

    private static void assertForm(String form, String outcome, int joined, boolean fullWidth, Map<String, Object> projection) {
        assertEquals(form, projection.get("jsonForm"));
        assertEquals(outcome, projection.get("outcome"));
        assertEquals(joined, projection.get("joinedLines"));
        assertEquals(fullWidth, projection.get("fullWidthLines"));
    }

    @Test
    void aLongObjectBrokenAtTheTerminalWidthIsRejoined() throws Exception {
        String place = "{\"name\":\"ab cd\",\"seq\":9876543}";
        // inside a string, inside a number, at the blank inside a string (both sides of it), between two tokens
        for (int offset : new int[] {place.indexOf("ab cd") + 1, place.indexOf("9876543") + 3, place.indexOf(' '),
                place.indexOf(' ') + 1, place.indexOf(",\"seq\"") + 1}) {
            String oneLine = longJson(place, offset);
            String answer = broken(oneLine);
            int lines = answer.split("\n").length;
            assertTrue(oneLine.length() >= 70_000 && lines == 18, "lines " + lines);
            Map<String, Object> projection = read(answer);
            boolean betweenTokens = offset == place.indexOf(",\"seq\"") + 1;
            // A break between two tokens is still one valid value, unless a later break falls inside a token.
            assertEquals("OK", projection.get("outcome"), "offset " + offset);
            if (!betweenTokens) assertForm("REJOINED", "OK", lines, true, projection);
            assertEquals(json(read(oneLine)), json(projection), "same key names and row counts as unbroken, offset " + offset);
            assertFalse(render(projection).contains(VALUE_MARK));
        }
    }

    @Test
    void theFormSaysWhyAnAnswerIsNotOneObjectAndNeverHoldsAValue() throws Exception {
        String whole = broken(longJson("{}", 0));
        Map<String, Object> cut = read(whole.substring(0, whole.length() - 100));
        assertForm("CUT_OFF", "NOT_JSON", 18, true, cut);
        assertFalse(cut.containsKey("json"), "no partial result");
        assertForm("CUT_OFF", "NOT_JSON", 0, false, read("{\"name\":\"" + VALUE_MARK));
        Map<String, Object> two = read("{\"a\":\"" + VALUE_MARK + "\"}\n{\"a\":2}");
        assertForm("MULTIPLE_VALUES", "NOT_JSON", 2, false, two);
        Map<String, Object> error = read("Cannot show " + VALUE_MARK);
        assertForm("NOT_JSON_TEXT", "NOT_JSON", 0, false, error);
        Map<String, Object> trailing = read("{\"a\":1}\n" + VALUE_MARK);
        assertForm("NOT_JSON_TEXT", "NOT_JSON", 2, false, trailing);
        assertForm("NOT_JSON_TEXT", "NOT_JSON", 2, false, read("{\"a\":1,,\n\"b\":2}"));
        assertForm("EMPTY", "EMPTY", 0, false, read(""));
        Map<String, Object> pretty = read("{\n  \"a\": \"" + VALUE_MARK + "\",\n  \"b\": [1, 2]\n}");
        assertForm("SINGLE_LINE", "OK", 0, false, pretty);
        for (Map<String, Object> projection : List.of(cut, two, error, trailing, pretty))
            assertFalse(render(projection).contains("TANGO"), "no value");
        assertFalse(NexusMeasurementProjection.project(Row.N7, completed("text", 0), "text", 1, Optional.empty())
                .containsKey("jsonForm"), "a text row is not read as JSON");
    }

    @Test
    void aSecretWordBrokenAcrossTwoLinesStillWithdrawsTheRow() {
        assertEquals("WITHDRAWN", read("{\"a\":\"pas\ns" + "word\"}").get("rowState"));
    }

    @Test
    void anAnswerBrokenByTheTerminalIsReadThroughTheStreamingSession() throws Exception {
        String place = "{\"name\":\"ab cd\",\"seq\":1}";
        for (int offset : new int[] {place.indexOf(' '), place.indexOf(' ') + 1}) {
            String oneLine = longJson(place, offset);
            String prompt = "sw-tango-04#";
            String terminal = Row.N10.literal() + "\r\n" + broken(oneLine).replace("\n", "\r\n") + "\r\n" + prompt;
            StringBuilder held = new StringBuilder();
            var result = ScriptedShellStream.run(Row.N10.literal(), terminal, prompt, line -> {
                if (held.length() > 0) held.append('\n');
                held.append(line);
            });
            assertEquals(broken(oneLine), held.toString(), "no character is lost at a break, blanks included");
            assertForm("REJOINED", "OK", 18, true,
                    NexusMeasurementProjection.project(Row.N10, result, held.toString(), 5, Optional.empty()));
        }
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
