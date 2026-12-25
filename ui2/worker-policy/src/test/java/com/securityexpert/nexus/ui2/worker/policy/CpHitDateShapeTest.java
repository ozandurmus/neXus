package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscript;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

@ScaledTimeout(60)
class CpHitDateShapeTest {
    private static final String DOMAIN_UID = "00000000-0000-0000-0000-000000000101";
    private static final String KEPT = "{\"posix\":1792303200000,\"iso-8601\":\"2026-10-18T06:00+0000\"}";
    private static final String NOTHING_KEPT = "KEPT:0,MISSING:0,NULL:0,NOT_POSITIVE:0,POSIX_ISO_DISAGREE:0,UNPARSEABLE:0";
    /** Each date class as the answer may carry it; null means the member is absent. */
    private static final Map<String, String> CLASSES = new LinkedHashMap<>();
    static {
        CLASSES.put("KEPT", KEPT);
        CLASSES.put("MISSING", null);
        CLASSES.put("NULL", "null");
        CLASSES.put("NOT_POSITIVE", "{\"posix\":0,\"iso-8601\":\"\"}");
        CLASSES.put("POSIX_ISO_DISAGREE", "{\"posix\":1792303200000,\"iso-8601\":\"2026-10-18T10:00+0000\"}");
        CLASSES.put("UNPARSEABLE", "{\"iso-8601\":\"yesterday\"}");
    }

    private final ObjectMapper json = new ObjectMapper();

    private static String hits(int value, String level, String first, String last) {
        return "{\"value\":" + value + ",\"level\":\"" + level + "\""
            + (first == null ? "" : ",\"first-date\":" + first) + (last == null ? "" : ",\"last-date\":" + last) + "}";
    }

    private JsonNode tree(String text) {
        try { return json.readTree(text); }
        catch (Exception invalid) { throw new AssertionError(invalid); }
    }

    private static List<String> shapeLines(JobTranscript transcript) {
        var bytes = new ByteArrayOutputStream();
        assertDoesNotThrow(() -> transcript.writeTo(bytes));
        return bytes.toString(StandardCharsets.UTF_8).lines().filter(l -> l.contains("cp_policy_hit_date_shape")).toList();
    }

    private static List<String> recorded(CpHitDateShape shape) {
        var transcript = new JobTranscript();
        try (var scope = JobTranscriptScope.open(transcript)) { shape.record(); }
        return shapeLines(transcript);
    }

    private static String only(String name) {
        return NOTHING_KEPT.replace(name + ":0", name + ":1");
    }

    @Test void everyDateClassIsCountedForZeroHitRulesAndForRulesWithHits() {
        for (var entry : CLASSES.entrySet()) {
            for (int value : List.of(0, 7)) {
                var shape = new CpHitDateShape();
                String rule = "{\"hits\":" + hits(value, value == 0 ? "zero" : "low", entry.getValue(), entry.getValue()) + "}";
                shape.layer("dom-1", List.of(tree("{\"rulebase\":[" + rule + "]}")));
                String line = recorded(shape).get(0);
                String mine = value == 0 ? "zero" : "hit", other = value == 0 ? "hit" : "zero";
                for (String date : List.of("first", "last")) {
                    assertTrue(line.contains(" " + mine + "_" + date + "_date=" + only(entry.getKey())), line);
                    assertTrue(line.contains(" " + other + "_" + date + "_date=" + NOTHING_KEPT), line);
                }
            }
        }
    }

    @Test void aZeroHitRuleKeepsAValidDate() {
        var counts = PolicyHitCounts.checkPoint(tree(hits(0, "zero", KEPT, KEPT)), "2026-12-24T00:00:00Z");
        assertEquals(0L, counts.hits());
        assertEquals("2026-10-18T06:00:00Z", counts.firstHit());
        assertEquals("2026-10-18T06:00:00Z", counts.lastHit());
    }

    @Test void nestedSectionsMissingHitsUnknownValuesAndOtherLevelsAreCounted() {
        var shape = new CpHitDateShape();
        shape.layer("dom-1", List.of(tree("{\"rulebase\":[{\"rulebase\":[{\"hits\":" + hits(0, "low", null, null) + "},{},"
            + "{\"hits\":null},{\"hits\":{\"level\":\"zero\"}}]}]}")));
        String line = recorded(shape).get(0);
        assertTrue(line.contains("zero_rules=1 hit_rules=0 value_unknown=1 hits_missing=2 zero_level_not_zero=1 "), line);
    }

    @Test void nothingReadWritesNothing() {
        assertTrue(recorded(new CpHitDateShape()).isEmpty());
    }

    private static String rule(String prefix, int number) {
        int value = number % 2 == 0 ? 0 : 5;
        return "{\"uid\":\"" + prefix + "-rule-" + number + "\",\"type\":\"access-rule\",\"rule-number\":" + number
            + ",\"name\":\"OBJ-RULE-" + number + "\",\"enabled\":true,\"source\":[\"any\"],\"destination\":[\"any\"],"
            + "\"service\":[\"any\"],\"action\":\"accept\",\"track\":{},\"hits\":"
            + hits(value, value == 0 ? "zero" : "low", KEPT, value == 0 ? null : KEPT) + "}";
    }

    private static String rulebase(String layer, int offset, int total) {
        int to = Math.min(offset + 100, total);
        var rules = new ArrayList<String>();
        for (int i = offset + 1; i <= to; i++) rules.add(rule(layer, i));
        return "{\"uid\":\"" + layer + "\",\"name\":\"OBJ-" + layer + "\",\"from\":" + (offset + 1) + ",\"to\":" + to
            + ",\"total\":" + total + ",\"rulebase\":[" + String.join(",", rules) + "],\"objects-dictionary\":["
            + "{\"uid\":\"any\",\"name\":\"Any\",\"type\":\"CpmiAnyObject\"},"
            + "{\"uid\":\"accept\",\"name\":\"Accept\",\"type\":\"RulebaseAction\"}]}";
    }

    private static ExecResult answer(String command) {
        String body;
        if (command.contains("show-access-layers")) return new ExecResult.Completed("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}", 0);
        if (command.contains("show-domains"))
            body = "{\"total\":1,\"objects\":[{\"uid\":\"" + DOMAIN_UID + "\",\"name\":\"DOM-TANGO-01\"}]}";
        else if (command.contains("show-last-published-session")) body = "{}";
        else if (command.contains("show-packages"))
            body = "{\"from\":1,\"to\":1,\"total\":1,\"packages\":[{\"uid\":\"pkg-1\",\"name\":\"OBJ-POLICY-01\",\"access-layers\":["
                + "{\"uid\":\"layer-a\",\"name\":\"OBJ-layer-a\"},{\"uid\":\"layer-b\",\"name\":\"OBJ-layer-b\"}],"
                + "\"installation-targets\":[]}]}";
        else if (command.contains("show-nat-rulebase")) body = "{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}";
        else {
            var offset = java.util.regex.Pattern.compile("offset '?([0-9]+)").matcher(command);
            int from = offset.find() ? Integer.parseInt(offset.group(1)) : 0;
            body = command.contains("layer-a") ? rulebase("layer-a", from, 150) : rulebase("layer-b", from, 10);
        }
        return new ExecResult.Completed(body, 0);
    }

    private List<String> collect(int sessions, PolicyCollectionRepository.Mode mode) {
        System.setProperty("ui2.policy.cp.collect-objects", "false");
        var transport = mock(DeviceTransport.class);
        var repository = mock(PolicyCollectionRepository.class);
        when(transport.connect(any(), any(), any())).thenAnswer(call -> {
            TransportSession session = () -> "synthetic-session";
            return new ConnectResult.Authenticated(session);
        });
        when(transport.execInteractive(any(), any(), any()))
            .thenAnswer(call -> answer(((ExecSpec) call.getArgument(1)).command()));
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
            anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var rows = GateRegistryFixtureLoader.loadFromStream(
            getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        GateRegistryPort gates = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref",
            PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR, DiscoveryRunState.FINISHED,
            Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        var request = new PolicyCollectionRepository.Request("mds-1", "", true, mode, "job-1", 1L, true);
        var transcript = new JobTranscript();
        try (var scope = JobTranscriptScope.open(transcript)) {
            var snapshots = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), sessions)
                .collect(run, request, () -> true);
            assertEquals(160, snapshots.get(0).ruleCount());
        } finally {
            System.clearProperty("ui2.policy.cp.collect-objects");
        }
        return shapeLines(transcript);
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void pagesAndLayersAddUpToOneLinePerDomainThatHoldsNoValue(int sessions) {
        var lines = collect(sessions, PolicyCollectionRepository.Mode.FULL);
        assertEquals(1, lines.size(), lines::toString);
        String line = lines.get(0);
        assertTrue(line.contains("[cp_policy_hit_date_shape] domain=" + PolicySnapshot.ref("mds-1", DOMAIN_UID)
            + " zero_rules=80 hit_rules=80 value_unknown=0 hits_missing=0 zero_level_not_zero=0"
            + " zero_first_date=" + NOTHING_KEPT.replace("KEPT:0", "KEPT:80")
            + " zero_last_date=" + NOTHING_KEPT.replace("MISSING:0", "MISSING:80")
            + " hit_first_date=" + NOTHING_KEPT.replace("KEPT:0", "KEPT:80")
            + " hit_last_date=" + NOTHING_KEPT.replace("KEPT:0", "KEPT:80")), line);
        for (String value : List.of("2026-10-18", "1792303200000", "OBJ-", "-rule-", "DOM-TANGO", DOMAIN_UID))
            assertFalse(line.substring(line.indexOf("[cp_policy")).contains(value), value);
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void aRunWithoutShowHitsWritesNoLine(int sessions) {
        assertTrue(collect(sessions, PolicyCollectionRepository.Mode.CHANGED_ONLY).isEmpty());
    }
}
