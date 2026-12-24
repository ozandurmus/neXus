package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The queue columns of Policy Insights Part R section 2.2 on the server: the I9 counter carries the hit facts and the install-on
 * targets, the I6 counter the hit facts, the I8 counter the comment preview; the AIView form withholds the comment and the target
 * names; insights.csv names a rule by the one rule label's name part and appends the counter facts. Synthetic names only; the
 * planted "raw" strings stand for operator text that must never reach a masked response.
 */
class PolicyInsightsQueueColumnsTest {
    private static final String RAW_COMMENT = "Vendor migration window for RAW-TICKET-4711 owned by raw.owner";
    private static final String RAW_GATEWAY = "GW-RAW-SECRET-01";
    private static final String RAW_TARGET = "FW-RAW-TARGET-09";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), MAPPER, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));
    { query.disabledRulesReader = snapshot -> Map.of(); }

    private static Rule with(Rule r, String name, String comment, Boolean enabled, HitCounts hits) {
        return new Rule(r.id(), r.uuid(), r.number(), name, enabled, r.source(), r.destination(), r.service(), r.application(), r.action(), r.log(),
            comment, r.extras(), hits);
    }
    private static HitCounts hits(Long count, String lastHit, String source) {
        return new HitCounts(count, null, lastHit, source, NOW.toString(), count != null && count == 0 ? "zero" : null, List.of());
    }
    private static Rule ended(Rule r) { return edit(r, r.source(), Map.of("time", List.of("t-ended"))); }
    private static String endsThreeDaysAgo() { return NOW.minus(Duration.ofDays(3)).toString().replace("Z", "").substring(0, 16); }

    /** CP package: five ended-schedule rules (I9), two High rules (I6) and three disabled rules (I8), with the install-on shapes the snapshot can hold. */
    private PolicySnapshot snapshot() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("t-ended", new PolicyObject("t-ended", "OBJ-TIME-ended", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", "2026-01-01T00:00", endsThreeDaysAgo(), List.of(), "UTC", true)));
        objects.put("gw-1", new PolicyObject("gw-1", RAW_GATEWAY, "gateway", List.of(), List.of(), "RESOLVED"));
        Rule a1 = with(ended(cp("a1", 1, "Accept", "host", "gw-1")), "NAME-A1", "", true, hits(57L, "2026-10-01T00:00:00Z", "mds"));
        Rule a2 = with(ended(cp("a2", 2, "Accept", "net", "missing-ref")), "NAME-A2", "", true, null);
        Rule a3 = with(ended(cp("a3", 3, "Drop", "host", "dev-9")), "NAME-A3", "", true, hits(0L, null, "device"));
        Rule a4 = with(ended(cp("a4", 4, "Drop", "net", "targets")), "NAME-A4", "", true, null);
        Rule a5 = with(ended(cp("a5", 5, "Accept", "group")), "", RAW_COMMENT, true, null);
        Rule h1 = with(cp("h1", 11, "Accept", "any", "any"), "NAME-H1", "", true, hits(12L, "2026-10-02T00:00:00Z", "device"));
        Rule h2 = with(cp("h2", 12, "Accept", "any", "any"), "NAME-H2", "", true, null);
        Rule d1 = with(cp("d1", 21, "Accept", "host", "any"), "NAME-D1", RAW_COMMENT + " " + "tail ".repeat(40), false, null);
        Rule d2 = with(cp("d2", 22, "Accept", "net", "any"), "NAME-D2", "  ", false, null);
        Rule d3 = with(cp("d3", 23, "Drop", "net", "any"), "", RAW_COMMENT, false, null);
        var base = cpSnapshot(cpSection("s1", null, a1, a2, a3, a4, a5, h1, h2, d1, d2, d3));
        Metadata bm = base.metadata();
        Metadata m = new Metadata(bm.id(), bm.sourceId(), bm.sourceName(), bm.vendor(), bm.containerId(), bm.containerName(), bm.name(), bm.collectedAt(),
            bm.artefactRef(), List.of(new Target("dev-9", RAW_TARGET, "", "IN_SYNC")));
        return new PolicySnapshot(m, base.sections(), objects);
    }
    private PolicyInsights.Report report(PolicySnapshot snapshot) {
        var verdicts = PolicyInsightsTest.verdicts("h1", PolicyInsightsTest.verdict("High", 7, "Any source", "Any destination"),
            "h2", PolicyInsightsTest.verdict("High", 8, "Any source"));
        return PolicyInsights.analyze(snapshot, PolicyInsightsTest.withVerdicts(snapshot, verdicts), null, Map.of(), 90);
    }
    private static PolicyInsights.Insight row(PolicyInsights.Report report, String type, String ruleId) {
        return PolicyInsightsTest.of(report, type).stream().filter(i -> i.rules().get(0).ruleId().equals(ruleId)).findFirst().orElseThrow();
    }

    @Test void theI9CounterCarriesTheHitFactsAsReportedAndNullWhenNoCounterWasReturned() {
        var report = report(snapshot());
        var withCounter = row(report, "I9", "a1").counter();
        assertEquals(57L, withCounter.get("hits")); assertEquals("2026-10-01T00:00:00Z", withCounter.get("lastHit"));
        assertEquals("mds", withCounter.get("hitSource")); assertEquals(NOW.toString(), withCounter.get("hitsCollectedAt"));
        var none = row(report, "I9", "a2").counter();
        assertTrue(none.containsKey("hits")); assertNull(none.get("hits"), "no counter returned is null, never 0");
        assertNull(none.get("lastHit")); assertNull(none.get("hitsCollectedAt"));
        var zero = row(report, "I9", "a3").counter();
        assertEquals(0L, zero.get("hits"), "a returned zero is the manager's zero"); assertNull(zero.get("lastHit")); assertEquals("device", zero.get("hitSource"));
    }

    @Test void theI9InstallOnIsTheResolvedNamesOrTheClosedWordUnknownNeverAnEmptyList() {
        var report = report(snapshot());
        assertEquals(List.of(Map.of("name", RAW_GATEWAY, "type", "gateway")), row(report, "I9", "a1").counter().get("installOn"));
        assertEquals(List.of("UNKNOWN"), row(report, "I9", "a2").counter().get("installOn"), "a reference the snapshot does not resolve");
        assertEquals(List.of(Map.of("name", RAW_TARGET, "deviceId", "dev-9")), row(report, "I9", "a3").counter().get("installOn"));
        assertEquals(List.of("Policy Targets"), row(report, "I9", "a4").counter().get("installOn"));
        assertEquals(List.of("UNKNOWN"), row(report, "I9", "a5").counter().get("installOn"), "a rule with no stored install-on is UNKNOWN, not 'all'");
        for (var insight : PolicyInsightsTest.of(report, "I9")) assertFalse(((List<?>) insight.counter().get("installOn")).isEmpty());
    }

    @Test void theI6CounterCarriesTheHitFacts() {
        var report = report(snapshot());
        var withCounter = row(report, "I6", "h1").counter();
        assertEquals(12L, withCounter.get("hits")); assertEquals("2026-10-02T00:00:00Z", withCounter.get("lastHit"));
        assertEquals("device", withCounter.get("hitSource")); assertEquals(NOW.toString(), withCounter.get("hitsCollectedAt"));
        assertEquals("High", withCounter.get("permissivenessLevel")); assertEquals(7, withCounter.get("permissivenessScore"));
        var none = row(report, "I6", "h2").counter();
        assertTrue(none.containsKey("hits")); assertNull(none.get("hits")); assertNull(none.get("lastHit"));
    }

    @Test void theI8CounterCarriesTheCommentPreviewCutAt120CharactersOnACharacterBoundary() {
        var report = report(snapshot());
        String preview = (String) row(report, "I8", "d1").counter().get("commentPreview");
        assertEquals(120, preview.codePointCount(0, preview.length()));
        assertTrue(preview.startsWith(RAW_COMMENT));
        assertNull(row(report, "I8", "d2").counter().get("commentPreview"), "a blank comment is null");
        assertEquals(RAW_COMMENT, row(report, "I8", "d3").counter().get("commentPreview"), "a short comment is kept whole");
        // The cut is on a character, never inside a surrogate pair.
        String astral = "x".repeat(119) + "😀" + "tail";
        String cut = PolicyInsights.commentPreview(astral);
        assertEquals(120, cut.codePointCount(0, cut.length()));
        assertTrue(cut.endsWith("😀"));
        assertEquals("x".repeat(120), PolicyInsights.commentPreview("x".repeat(120)));
        assertEquals("x".repeat(120), PolicyInsights.commentPreview("x".repeat(121)).substring(0, 120));
        assertNull(PolicyInsights.commentPreview(null));
        assertNull(PolicyInsights.commentPreview(""));
    }

    @Test void theAiviewFormWithholdsTheCommentAndTheTargetNamesAndKeepsHitNumbersAndDates() {
        Object body = query.insights(snapshot(), 0, "", "", 90).body();
        String raw = MAPPER.valueToTree(body).toString();
        assertTrue(raw.contains(RAW_COMMENT)); assertTrue(raw.contains(RAW_GATEWAY)); assertTrue(raw.contains(RAW_TARGET), "the planted values are in the unmasked form");
        JsonNode masked = MAPPER.valueToTree(PolicyPrivacy.mask(MAPPER.convertValue(body, Map.class), "", names, ips));
        String text = masked.toString();
        for (String planted : List.of(RAW_COMMENT, "RAW-TICKET-4711", "raw.owner", RAW_GATEWAY, RAW_TARGET)) assertFalse(text.contains(planted), "reached the AIView form: " + planted);
        for (JsonNode insight : masked.path("insights")) {
            JsonNode counter = insight.path("counter");
            switch (insight.path("insightType").asText()) {
                case "I8" -> { if (!counter.path("commentPreview").isNull()) assertEquals("Withheld in AIView", counter.path("commentPreview").asText()); }
                case "I9" -> {
                    assertTrue(counter.path("installOn").isArray() && counter.path("installOn").size() > 0);
                    for (JsonNode entry : counter.path("installOn")) assertTrue(entry.isObject() ? entry.path("name").asText().length() > 0 : List.of("UNKNOWN", "Policy Targets").contains(entry.asText()));
                }
                default -> { }
            }
        }
        // Hit numbers, dates and the source word pass; the install-on target keeps its link to the enrolled device.
        JsonNode a1 = null, a3 = null;
        for (JsonNode insight : masked.path("insights")) {
            if (!"I9".equals(insight.path("insightType").asText())) continue;
            String id = insight.path("rules").get(0).path("ruleId").asText();
            if (id.equals("a1")) a1 = insight.path("counter");
            if (id.equals("a3")) a3 = insight.path("counter");
        }
        assertNotNull(a1); assertNotNull(a3);
        assertEquals(57, a1.path("hits").asInt()); assertEquals("2026-10-01T00:00:00Z", a1.path("lastHit").asText()); assertEquals("mds", a1.path("hitSource").asText());
        assertEquals("dev-9", a3.path("installOn").get(0).path("deviceId").asText());
        assertEquals(names.maskDeviceName(RAW_TARGET, null, "dev-9"), a3.path("installOn").get(0).path("name").asText(), "the pseudonym the device screens use");
    }

    private static final Pattern CELL = Pattern.compile("\"((?:[^\"]|\"\")*)\"");
    private static List<List<String>> csv(byte[] bytes) {
        List<List<String>> out = new ArrayList<>();
        String[] lines = new String(bytes, StandardCharsets.UTF_8).split("\r\n");
        out.add(List.of(lines[0].split(",")));
        for (int i = 1; i < lines.length; i++) {
            List<String> cells = new ArrayList<>();
            Matcher m = CELL.matcher(lines[i]);
            while (m.find()) cells.add(m.group(1).replace("\"\"", "\""));
            out.add(cells);
        }
        return out;
    }
    private static List<String> csvRow(List<List<String>> rows, String type, String ruleId) {
        int ids = rows.get(0).indexOf("Rule ids");
        return rows.stream().skip(1).filter(r -> r.get(1).equals(type) && r.get(ids).equals(ruleId)).findFirst().orElseThrow();
    }

    @Test void theRuleNamesCellFollowsTheOneRuleLabelAndTheCounterFactsAreAppendedAfterTheOldColumns() {
        var rows = csv(query.insightsCsv(snapshot(), "", "", 90, false));
        var header = rows.get(0);
        int n = header.size();
        assertEquals(List.of("Seen in logs state", "Seen in logs last day (UTC)", "Covered log days", "Hits", "Last hit", "Install-on", "Comment preview"), header.subList(n - 7, n));
        int names = header.indexOf("Rule names");
        assertEquals("NAME-A1", csvRow(rows, "I9", "a1").get(names), "a name wins over a comment");
        assertEquals(RAW_COMMENT, csvRow(rows, "I9", "a5").get(names), "an unnamed rule with a comment is named by its comment, never empty");
        assertEquals(RAW_COMMENT, csvRow(rows, "I8", "d3").get(names));
        int hits = n - 4, lastHit = n - 3, installOn = n - 2, comment = n - 1;
        var a1 = csvRow(rows, "I9", "a1");
        assertEquals(List.of("57", "2026-10-01T00:00:00Z", RAW_GATEWAY, ""), a1.subList(hits, n));
        assertEquals(List.of("no counter returned", "", "UNKNOWN", ""), csvRow(rows, "I9", "a2").subList(hits, n));
        assertEquals(List.of("0", PolicyZeroHits.sentence(null), RAW_TARGET, ""), csvRow(rows, "I9", "a3").subList(hits, n), "a zero-hit row says since when the counters count");
        assertEquals("Policy Targets", csvRow(rows, "I9", "a4").get(installOn));
        assertEquals(List.of("12", "2026-10-02T00:00:00Z", "", ""), csvRow(rows, "I6", "h1").subList(hits, n));
        assertEquals("no counter returned", csvRow(rows, "I6", "h2").get(hits));
        var d1 = csvRow(rows, "I8", "d1");
        assertEquals(List.of("", "", ""), d1.subList(hits, installOn + 1));
        assertEquals(120, d1.get(comment).codePointCount(0, d1.get(comment).length()));
        assertEquals("", csvRow(rows, "I8", "d2").get(comment));
        for (var row : rows.subList(1, rows.size())) {
            assertEquals(n, row.size(), "every row has every column");
            if (!List.of("I6", "I8", "I9").contains(row.get(1))) assertEquals(List.of("", "", "", ""), row.subList(hits, n), "empty for " + row.get(1));
        }
    }

    @Test void aMaskedCallerGetsTheMaskedNameOnlyAndNoCommentOrTargetNameInTheFile() {
        byte[] bytes = query.insightsCsv(snapshot(), "", "", 90, true);
        String text = new String(bytes, StandardCharsets.UTF_8);
        for (String planted : List.of(RAW_COMMENT, "RAW-TICKET-4711", "raw.owner", RAW_GATEWAY, RAW_TARGET, "tail tail")) assertFalse(text.contains(planted), "reached the masked file: " + planted);
        var rows = csv(bytes);
        int names = rows.get(0).indexOf("Rule names"), n = rows.get(0).size();
        // The unnamed rule has no comment fallback: the cell is the masked name only (empty or its pseudonym), never the comment.
        assertFalse(csvRow(rows, "I9", "a5").get(names).contains("Vendor"));
        assertEquals("Withheld in AIView", csvRow(rows, "I8", "d1").get(n - 1));
        assertEquals("57", csvRow(rows, "I9", "a1").get(n - 4), "a hit number passes");
        assertEquals("2026-10-01T00:00:00Z", csvRow(rows, "I9", "a1").get(n - 3));
        assertEquals("UNKNOWN", csvRow(rows, "I9", "a2").get(n - 2));
        assertEquals(rows.size(), csv(query.insightsCsv(snapshot(), "", "", 90, false)).size(), "the masked file has the rows of the plain file");
        // The unnamed rule's cell is not the "unnamed" placeholder either.
        assertFalse(text.toLowerCase().contains("unnamed rule"));
    }
}
