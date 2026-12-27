package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * A {@code show-access-rule} answer against the stored form of the same rule. The collector's mapping lives in
 * {@code worker-policy}, so the stored side is written here as that mapping keeps it ({@code ANY} for the any object).
 */
class CpRuleComparisonTest {

    @Test
    void anAnswerAndTheStoredFormGiveTheSameDigest() throws JsonProcessingException {
        String answer = "{\"uid\":\"r-1\",\"name\":\"rule-a\",\"layer\":\"l-1\",\"enabled\":false,"
                + "\"comments\":\"a & b\",\"source\":[{\"uid\":\"o-2\",\"name\":\"host-b\"},"
                + "{\"uid\":\"o-1\",\"name\":\"host-a\"}],\"source-negate\":true,"
                + "\"destination\":[{\"uid\":\"o-0\",\"name\":\"Any\"}],\"service\":[{\"uid\":\"o-0\",\"name\":\"Any\"}],"
                + "\"action\":{\"uid\":\"a-1\",\"name\":\"Accept\"},\"meta-info\":{\"lock\":\"unlocked\"},"
                + "\"track\":{\"type\":{\"uid\":\"t-1\",\"name\":\"Log\"},\"accounting\":false,\"alert\":\"none\","
                + "\"per-connection\":true,\"per-session\":false,\"enable-firewall-session\":false},"
                + "\"install-on\":[{\"uid\":\"o-3\",\"name\":\"Policy Targets\"}],"
                + "\"time\":[{\"uid\":\"o-0\",\"name\":\"Any\"}]}";
        CpRule live = CpParsers.rule(CpParsers.JSON.readTree(answer)).orElseThrow();

        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        objects.put("1", new PolicySnapshot.PolicyObject("1", "host-a", "host", List.of(), List.of(), "RESOLVED"));
        objects.put("2", new PolicySnapshot.PolicyObject("2", "host-b", "host", List.of(), List.of(), "RESOLVED"));
        objects.put("0", new PolicySnapshot.PolicyObject("0", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("3", new PolicySnapshot.PolicyObject("3", "Policy Targets", "unresolved", List.of(), List.of(),
                "UNSUPPORTED"));
        Map<String, List<String>> extras = Map.of("track-accounting", List.of("false"), "track-alert", List.of("none"),
                "track-per-connection", List.of("true"), "track-per-session", List.of("false"), "install-on",
                List.of("3"), "time", List.of("0"));
        PolicySnapshot.Rule rule = new PolicySnapshot.Rule("r", "r-1", 1, "rule-a", false,
                new PolicySnapshot.Cell(List.of("2", "1"), true), new PolicySnapshot.Cell(List.of("0"), false),
                new PolicySnapshot.Cell(List.of("0"), false), new PolicySnapshot.Cell(List.of(), false), "Accept", "Log",
                "a & b", extras);
        PolicySnapshot snapshot = new PolicySnapshot(new PolicySnapshot.Metadata("policy-1", "manager-1",
                "Synthetic manager", "CP", "container-1", "DOM-TANGO", "Standard", "2026-12-26T12:00:00Z", "artifact-1",
                List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "", "UNKNOWN"))), List.of(), objects);

        assertEquals(RuleComparison.digest(StoredRuleContent.of(snapshot, rule).orElseThrow()),
                live.comparisonDigest().orElseThrow());

        // A field the manager's answer leaves out, or leaves without a name, is never read as equal.
        for (String without : List.of("accounting", "alert", "per-connection", "per-session",
                "enable-firewall-session", "type")) {
            var cut = (ObjectNode) CpParsers.JSON.readTree(answer);
            ((ObjectNode) cut.path("track")).remove(without);
            assertTrue(CpParsers.rule(cut).orElseThrow().comparisonDigest().isEmpty(), without);
        }
        for (String without : List.of("track", "install-on", "time")) {
            var cut = (ObjectNode) CpParsers.JSON.readTree(answer);
            cut.remove(without);
            assertTrue(CpParsers.rule(cut).map(CpRule::comparisonDigest).flatMap(digest -> digest).isEmpty(), without);
        }
    }

    /** Measured on the real manager on 2026-12-27: the copy comes from a read-write session, the proof from a read-only one. */
    @Test
    void whatASessionMayDoWithARuleIsNotPartOfTheRule() throws JsonProcessingException {
        String rule = "{\"uid\":\"r-1\",\"name\":\"rule-a\",\"layer\":\"l-1\",\"enabled\":true,\"comments\":\"\","
                + "\"meta-info\":{\"lock\":\"unlocked\"},\"service-resource\":\"\",\"tags\":[],"
                + "\"source\":[{\"uid\":\"o-1\",\"name\":\"host-a\"}],\"available-actions\":{\"edit\":\"%s\"}}";
        CpRule writer = CpParsers.rule(CpParsers.JSON.readTree(rule.formatted("true"))).orElseThrow();
        CpRule reader = CpParsers.rule(CpParsers.JSON.readTree(rule.formatted("false"))).orElseThrow();
        assertEquals(writer.contentDigest(), reader.contentDigest());
        assertEquals(List.of(), writer.stored().differingContent(reader.stored()));
        assertEquals(List.of(), writer.stored().unknownFields());

        var other = (ObjectNode) CpParsers.JSON.readTree(rule.formatted("true").replace("o-1", "o-2"));
        other.putArray("tags").add("kept");
        CpRule changed = CpParsers.rule(other).orElseThrow();
        assertNotEquals(writer.contentDigest(), changed.contentDigest());
        assertEquals(List.of("source", "tags"), writer.stored().differingContent(changed.stored()));
        assertEquals(List.of("tags"), changed.stored().unknownFields());
    }
}
