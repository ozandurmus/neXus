package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZA;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZC;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panRuleCells;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSection;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredUpload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredValueSet;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * ROU ledger L9, I14: the observed-narrower findings reach the Insights endpoint from the ledger's sealed value sets (amendment section 12;
 * ROU-L9, ROU-L11; design 6.2). Synthetic ledger rows, synthetic addresses (192.0.2.0/24, 198.51.100.0/24) and a synthetic Palo Alto package;
 * the day clock is fixed. Nothing here is real-environment evidence.
 */
class PolicyInsightsObservedNarrowerWiringTest {
    static final LocalDate TODAY = LocalDate.parse("2026-11-30");
    static final Map<String, PolicyObject> OBJECTS = objects();
    static final PolicySnapshot SNAPSHOT = snapshot();
    static final String KEY_R1 = PolicySnapshot.ref("pan", SNAPSHOT.metadata().id(), "uuid-r1");
    static final String KEY_R2 = PolicySnapshot.ref("pan", SNAPSHOT.metadata().id(), "uuid-r2");

    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> m = new LinkedHashMap<>();
        m.put("any", new PolicyObject("any", "any", "any", List.of(), List.of(), "RESOLVED"));
        m.put("net-lo", new PolicyObject("net-lo", "OBJ-ADDR-01", "address", List.of(), List.of("ip-netmask: 192.0.2.0/30"), "RESOLVED"));
        m.put("net-other", new PolicyObject("net-other", "OBJ-ADDR-02", "address", List.of(), List.of("ip-netmask: 198.51.100.0/30"), "RESOLVED"));
        m.put("web", new PolicyObject("web", "OBJ-SVC-01", "service", List.of(), List.of("protocol/tcp/port: 80-90"), "RESOLVED"));
        return m;
    }

    static PolicySnapshot snapshot() {
        // r1: any -> any on tcp 80-90 (High: any source and any destination). r2: two named networks (not High).
        var r1 = panRuleCells("r1", 1, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("any"), List.of("any"), List.of("web"), List.of("any"), Map.of());
        var r2 = panRuleCells("r2", 2, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("net-lo"), List.of("net-other"), List.of("web"), List.of("any"), Map.of());
        var base = PolicyUnionCoverTest.panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase", r1, r2));
        return new PolicySnapshot(base.metadata(), base.sections(), OBJECTS);
    }

    static Instant at(LocalDate day) { return day.atStartOfDay(ZoneOffset.UTC).toInstant(); }

    static ObservedValueSetSealer sealer(int fill) {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) fill);
        return new ObservedValueSetSealer(ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
    }

    /** A ledger of one scope: the days an upload was stored, their coverage words and sealed value sets; answers only the read methods. */
    static final class Fake {
        final List<StoredUpload> uploads = new ArrayList<>();
        final List<CoverageRow> coverage = new ArrayList<>();
        final List<StoredValueSet> sets = new ArrayList<>();
        final List<String> reads = new ArrayList<>();
        boolean unreadable;
    }

    static final Function<Integer, List<String>> SOURCE = i -> List.of(i % 2 == 0 ? "192.0.2.1/32" : "192.0.2.2/32");
    static final List<String> DESTINATION = List.of("198.51.100.8/31"), SERVICE = List.of("tcp/80", "tcp/82");

    /** {@code days} covered days ending the day before today, each with one upload and a sealed set per cell, for {@code key}. */
    static Fake ledgerWith(String key, int days, ObservedValueSetSealer sealer) {
        return ledgerWith(key, days, sealer, SOURCE, DESTINATION, SERVICE);
    }
    static Fake ledgerWith(String key, int days, ObservedValueSetSealer sealer, Function<Integer, List<String>> source,
            List<String> destination, List<String> service) {
        var fake = new Fake();
        for (int i = 0; i < days; i++) {
            LocalDate day = TODAY.minusDays(i + 1);
            String upload = "upload-" + String.format("%04d", i);
            fake.uploads.add(new StoredUpload(upload, SNAPSHOT.metadata().id(), day, List.of("device-1"), "S1", "d".repeat(64), "LIVE", 10, 10, 0, 0, List.of("device-1")));
            fake.coverage.add(new CoverageRow(key, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
            fake.sets.add(set(upload, key, Cell.SOURCE, source.apply(i), sealer, day));
            fake.sets.add(set(upload, key, Cell.DESTINATION, destination, sealer, day));
            fake.sets.add(set(upload, key, Cell.SERVICE, service, sealer, day));
        }
        return fake;
    }
    static StoredValueSet set(String upload, String key, Cell cell, List<String> entries, ObservedValueSetSealer sealer, LocalDate day) {
        return new StoredValueSet(upload, key, cell, entries.size(), false, sealer.seal(RouObservedValueSets.serialise(entries)), at(day));
    }
    static StoredValueSet tooDiverse(String upload, String key, Cell cell, LocalDate day) {
        return new StoredValueSet(upload, key, cell, 0, true, null, at(day));
    }

    static RouLedgerRepository repositoryOf(Fake fake) {
        return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(), new Class<?>[] {RouLedgerRepository.class},
            (proxy, method, args) -> {
                fake.reads.add(method.getName());
                if (fake.unreadable) throw new IllegalStateException("synthetic ledger outage");
                return switch (method.getName()) {
                    case "usage" -> List.of();
                    case "coverage" -> fake.coverage.stream().filter(c -> c.ruleKey().equals(args[1])).toList();
                    case "uploadsSince" -> fake.uploads.stream().filter(u -> !u.day().isBefore((LocalDate) args[1])).toList();
                    case "valueSets" -> fake.sets.stream().filter(s -> s.ruleKey().equals(args[1])).toList();
                    default -> throw new AssertionError("the Insights read path called " + method.getName());
                };
            });
    }

    PolicyQueryService serviceWith(Fake fake, ObservedValueSetSealer sealer) {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        query.useLedger(repositoryOf(fake), PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, Clock.fixed(at(TODAY), ZoneOffset.UTC));
        query.useValueSetSealer(() -> Optional.of(sealer));
        return query;
    }
    JsonNode json(Object body) { return mapper.valueToTree(body); }
    JsonNode i14(Fake fake, ObservedValueSetSealer sealer) { return json(serviceWith(fake, sealer).insights(SNAPSHOT, 0, "I14", "", 90).body()); }
    JsonNode all(Fake fake, ObservedValueSetSealer sealer) { return json(serviceWith(fake, sealer).insights(SNAPSHOT, 0, "", "", 90).body()); }

    JsonNode i14Row(Fake fake, ObservedValueSetSealer sealer) {
        var rows = i14(fake, sealer);
        assertEquals(1, rows.path("total").asInt());
        return rows.path("insights").get(0);
    }
    static JsonNode notEvaluable(JsonNode body, String type) {
        for (JsonNode n : body.path("notEvaluable")) if (type.equals(n.path("insightType").asText())) return n;
        return null;
    }
    static String i14Reasons(JsonNode body) {
        var out = new StringBuilder();
        for (JsonNode n : body.path("notEvaluable")) if ("I14".equals(n.path("insightType").asText())) out.append(n.path("evidence").get(0).asText()).append('|');
        return out.toString();
    }

    @Test void aHighRuleWithFortyDaysGivesOneI14WithTheWindowAndTheProposal() {
        var sealer = sealer(7);
        var row = i14Row(ledgerWith(KEY_R1, 40, sealer), sealer);
        assertEquals("I14", row.path("insightType").asText());
        assertEquals("SUPPORTED", row.path("evidenceGrade").asText());
        assertEquals("r1", row.path("rules").get(0).path("ruleId").asText());
        assertEquals("Not seen in the covered period. This is not proof that the object is unused.", row.path("evidence").get(0).asText());
        assertEquals("Observed on 40 days of the last 90.", row.path("evidence").get(1).asText());
        assertEquals(PolicyInsightsObservedNarrower.PROPOSAL, row.path("evidence").get(2).asText());
        assertEquals(0, row.path("insightCaveats").size());
        assertEquals("NONE", row.path("raiseTo").path("insightNeeds").asText());
        var counter = row.path("counter");
        assertEquals(40, counter.path("observedDays").asInt()); assertEquals(90, counter.path("windowDays").asInt());
        var source = counter.path("cells").get(0);
        assertEquals("source", source.path("dimension").asText()); assertEquals("NARROWABLE", source.path("narrowState").asText());
        assertEquals(1, source.path("narrowToEntries").asInt()); assertEquals(1, source.path("reuseObjects").asInt());
        // The existing object that covers both observed hosts is reused; the destination has none, so the smallest prefix is proposed.
        assertEquals("net-lo", counter.path("narrowTo").path("source").path("objectIds").get(0).asText());
        assertEquals("198.51.100.8/31", counter.path("narrowTo").path("destination").path("entries").get(0).asText());
        assertEquals(1, counter.path("cells").get(1).path("narrowToEntries").asInt());
        assertEquals(List.of("tcp/80", "tcp/82"), List.of(counter.path("narrowTo").path("service").path("entries").get(0).asText(), counter.path("narrowTo").path("service").path("entries").get(1).asText()));
        assertEquals(1, all(ledgerWith(KEY_R1, 40, sealer), sealer).path("byType").path("I14").asInt());
        // The rule that is not High (r2) never appears, and is not counted as left out either.
        assertEquals(0, i14(ledgerWith(KEY_R2, 40, sealer), sealer).path("total").asInt());
        assertEquals("", i14Reasons(all(ledgerWith(KEY_R2, 40, sealer), sealer)).replace(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON + "|", ""));
    }

    @Test void theWarningIsGivenUnlessOneRuleIsProvenExactAndSurvivesMasking() {
        var sealer = sealer(7);
        // Two or more observed values in every cell, and a reused object holding hosts nobody was seen using.
        var warned = i14(ledgerWith(KEY_R1, 40, sealer), sealer);
        var row = warned.path("insights").get(0);
        assertTrue(row.path("counter").path("mayAllowUnobserved").asBoolean());
        assertEquals(PolicyInsightsObservedNarrower.COMBINATIONS_WARNING, row.path("evidence").get(3).asText());
        var masked = json(PolicyPrivacy.mask(mapper.convertValue(warned, Map.class), "", names, ips)).path("insights").get(0);
        assertTrue(masked.path("counter").path("mayAllowUnobserved").asBoolean());
        assertEquals(PolicyInsightsObservedNarrower.COMBINATIONS_WARNING, masked.path("evidence").get(3).asText());
        // Two sources that no object holds, one destination, one port: proven exact.
        Function<Integer, List<String>> sources = i -> List.of(i % 2 == 0 ? "192.0.2.9/32" : "192.0.2.11/32");
        var exact = i14Row(ledgerWith(KEY_R1, 40, sealer, sources, List.of("198.51.100.8/32"), List.of("tcp/80")), sealer);
        assertTrue(exact.path("counter").has("mayAllowUnobserved"));
        assertFalse(exact.path("counter").path("mayAllowUnobserved").asBoolean());
        assertEquals(3, exact.path("evidence").size());
    }

    @Test void theDetailAnswersForTheInsight() {
        var sealer = sealer(7);
        var id = i14Row(ledgerWith(KEY_R1, 40, sealer), sealer).path("insightId").asText();
        var detail = json(serviceWith(ledgerWith(KEY_R1, 40, sealer), sealer).insightDetail(SNAPSHOT, id, 90).orElseThrow().body());
        assertEquals("I14", detail.path("insight").path("insightType").asText());
    }

    @Test void twentyNineDaysIsUnderObservationNamedAndNotAnInsight() {
        var sealer = sealer(7);
        var body = all(ledgerWith(KEY_R1, 29, sealer), sealer);
        assertEquals(0, body.path("byType").path("I14").asInt());
        var named = notEvaluable(body, "I14");
        assertEquals(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, named.path("evidence").get(0).asText());
        assertEquals(1, named.path("rules").asInt());
        assertEquals("NOT_EVALUABLE", named.path("evidenceGrade").asText());
        assertEquals(1, i14(ledgerWith(KEY_R1, 30, sealer), sealer).path("total").asInt(), "30 days is the minimum");
    }

    PolicyQueryService serviceWithMinDays(Fake fake, ObservedValueSetSealer sealer, int minDays) {
        var query = serviceWith(fake, sealer);
        query.useMinValueSetDays(() -> minDays);
        return query;
    }

    @Test void theMinimumCoveredDaysIsTheOperatorSettingLoweredGivesAProposalRaisedTakesItAway() {
        var sealer = sealer(7);
        // 29 covered days: under observation at the default minimum of 30, a proposal once the setting is 20.
        assertEquals(0, i14(ledgerWith(KEY_R1, 29, sealer), sealer).path("total").asInt());
        var lowered = json(serviceWithMinDays(ledgerWith(KEY_R1, 29, sealer), sealer, 20).insights(SNAPSHOT, 0, "I14", "", 90).body());
        assertEquals(1, lowered.path("total").asInt());
        assertEquals(20, lowered.path("insights").get(0).path("counter").path("minValueSetDays").asInt(), "the proposal names the minimum it was made under");
        // 40 covered days: a proposal at the default, none and under observation once the setting is 45.
        assertEquals(1, i14(ledgerWith(KEY_R1, 40, sealer), sealer).path("total").asInt());
        var raisedService = serviceWithMinDays(ledgerWith(KEY_R1, 40, sealer), sealer, 45);
        assertEquals(0, json(raisedService.insights(SNAPSHOT, 0, "I14", "", 90).body()).path("total").asInt());
        var named = notEvaluable(json(raisedService.insights(SNAPSHOT, 0, "", "", 90).body()), "I14");
        assertEquals(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, named.path("evidence").get(0).asText());
    }

    @Test void onlyCoveredDaysCountTowardTheMinimum() {
        var sealer = sealer(7);
        var fake = ledgerWith(KEY_R1, 40, sealer);
        for (int i = 0; i < 15; i++) fake.coverage.set(i, new CoverageRow(KEY_R1, fake.coverage.get(i).day(), CoverageWord.PARTIAL_GATEWAYS, 1, SnapshotBasis.SNAPSHOT_IN_FORCE));
        // 25 covered days: the partial days do not count (their sets would miss a gateway), so the rule is under observation.
        assertEquals(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON + "|", i14Reasons(all(fake, sealer)).replace(PolicyInsightsUnusedMemberFacts.LEDGER_EMPTY + "|", ""));
        assertEquals(0, i14(fake, sealer).path("total").asInt());
    }

    @Test void aTooDiverseSetInTheWindowIsNamedNeverASilentGap() {
        var sealer = sealer(7);
        var fake = ledgerWith(KEY_R1, 40, sealer);
        LocalDate day = TODAY.minusDays(5);
        fake.sets.removeIf(s -> s.uploadId().equals("upload-0004"));
        for (Cell cell : List.of(Cell.SOURCE, Cell.DESTINATION, Cell.SERVICE)) fake.sets.add(tooDiverse("upload-0004", KEY_R1, cell, day));
        var body = all(fake, sealer);
        assertEquals(0, body.path("byType").path("I14").asInt());
        assertEquals(PolicyInsightsObservedNarrower.TOO_DIVERSE_REASON, notEvaluable(body, "I14").path("evidence").get(0).asText());
        // Only the source cell too diverse: the other two cells still narrow, the source cell says so.
        var partial = ledgerWith(KEY_R1, 40, sealer);
        partial.sets.removeIf(s -> s.uploadId().equals("upload-0004") && s.cell() == Cell.SOURCE);
        partial.sets.add(tooDiverse("upload-0004", KEY_R1, Cell.SOURCE, day));
        var row = i14Row(partial, sealer);
        assertEquals("TOO_DIVERSE", row.path("counter").path("cells").get(0).path("narrowState").asText());
        assertEquals("NARROWABLE", row.path("counter").path("cells").get(1).path("narrowState").asText());
        assertEquals(0, row.path("counter").path("cells").get(0).path("narrowToEntries").asInt());
        assertFalse(row.path("counter").path("narrowTo").has("source"));
    }

    @Test void aSetThatCannotBeOpenedIsNamedNotEmpty() {
        var written = sealer(7);
        var body = all(ledgerWith(KEY_R1, 40, written), sealer(9));
        assertEquals(0, body.path("byType").path("I14").asInt());
        assertEquals(PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE, notEvaluable(body, "I14").path("evidence").get(0).asText());
        // No key at all while sets are stored: the same named answer.
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        query.useLedger(repositoryOf(ledgerWith(KEY_R1, 40, written)), Clock.fixed(at(TODAY), ZoneOffset.UTC));
        var noKey = json(query.insights(SNAPSHOT, 0, "", "", 90).body());
        assertEquals(PolicyInsightsObservedNarrower.VALUE_SET_UNREADABLE, notEvaluable(noKey, "I14").path("evidence").get(0).asText());
    }

    @Test void anUnreadableLedgerIsNamedNotHidden() {
        var sealer = sealer(7);
        var fake = ledgerWith(KEY_R1, 40, sealer);
        fake.unreadable = true;
        var body = all(fake, sealer);
        assertEquals(0, body.path("byType").path("I14").asInt());
        assertEquals(PolicyInsightsObservedNarrower.LEDGER_UNREADABLE, notEvaluable(body, "I14").path("evidence").get(0).asText());
    }

    @Test void aRuleThatDoesNotLogGivesNoI14AndIsNotCountedAsLeftOut() {
        var sealer = sealer(7);
        for (var word : List.of(CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN)) {
            var fake = ledgerWith(KEY_R1, 40, sealer);
            fake.coverage.add(new CoverageRow(KEY_R1, TODAY, word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
            var body = all(fake, sealer);
            assertEquals(0, body.path("byType").path("I14").asInt(), word.name());
            assertEquals("", i14Reasons(body), word.name());
        }
    }

    @Test void aCheckPointRuleStaysLogUnknownAndGivesNoI14() {
        // The table of the amendment has no logged Check Point track yet (L2): the rule is LOG_UNKNOWN, so the ledger never marks it COVERED.
        assertTrue(RouLogSettingTable.AMENDMENT.cpLogged().isEmpty());
        var cp = PolicyInsightsUnusedMemberWiringTest.CP;
        var fake = new Fake();
        for (int i = 0; i < 40; i++) fake.coverage.add(new CoverageRow(PolicyInsightsUnusedMemberWiringTest.CP_KEY_A, TODAY.minusDays(i + 1), CoverageWord.LOG_UNKNOWN, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        var result = PolicyInsightsObservedNarrowerFacts.build(cp, Set.of("c1"), PolicyInsightsObservedNarrowerFacts.Ledger.of(repositoryOf(fake)),
            () -> Optional.of(sealer(7)), PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
        assertTrue(result.items().isEmpty());
        assertTrue(result.notEvaluable().isEmpty());
        assertFalse(result.unreadable());
    }

    @Test void aKeylessHighRuleIsCountedAndNoLedgerMeansNothingIsEvaluated() {
        var sealer = sealer(7);
        var noKeys = PolicyInsightsObservedNarrowerFacts.build(SNAPSHOT, Set.of("r1"), PolicyInsightsObservedNarrowerFacts.Ledger.of(repositoryOf(new Fake())),
            () -> Optional.of(sealer), (s, sec, r) -> Optional.empty(), TODAY);
        assertEquals(Map.of(PolicyInsightsObservedNarrower.RULE_KEY_MISSING, 1), noKeys.notEvaluable());
        assertTrue(noKeys.items().isEmpty());
        var body = json(new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).insights(SNAPSHOT, 0, "", "", 90).body());
        assertEquals(0, body.path("byType").path("I14").asInt());
        assertTrue(body.path("byType").has("I14"));
        assertTrue(PolicyInsights.TYPES.contains("I14"));
    }

    @Test void theAiViewProjectionKeepsTheCountsAndNoObservedValue() {
        var sealer = sealer(7);
        var body = i14(ledgerWith(KEY_R1, 40, sealer), sealer);
        var raw = body.toString();
        assertTrue(raw.contains("net-lo") && raw.contains("198.51.100.8/31") && raw.contains("tcp/80"), "a raw-view role sees the entries");
        var masked = json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        var text = masked.toString();
        for (String value : List.of("192.0.2", "198.51.100", "tcp/80", "tcp/82", "net-lo", "/31", "/32")) assertFalse(text.contains(value), value);
        var row = masked.path("insights").get(0);
        assertEquals("I14", row.path("insightType").asText());
        assertEquals("SUPPORTED", row.path("evidenceGrade").asText());
        assertEquals("Not seen in the covered period. This is not proof that the object is unused.", row.path("evidence").get(0).asText());
        assertEquals("Observed on 40 days of the last 90.", row.path("evidence").get(1).asText());
        assertEquals(PolicyInsightsObservedNarrower.PROPOSAL, row.path("evidence").get(2).asText());
        var counter = row.path("counter");
        assertEquals(40, counter.path("observedDays").asInt());
        assertEquals("NARROWABLE", counter.path("cells").get(0).path("narrowState").asText());
        assertEquals(1, counter.path("cells").get(0).path("narrowToEntries").asInt());
        assertEquals(1, counter.path("cells").get(0).path("reuseObjects").asInt());
        assertEquals("source", counter.path("cells").get(0).path("dimension").asText());
        assertEquals(0, counter.path("narrowTo").size(), "counts only: the proposal's entries are removed");
    }

    @Test void theAiViewProjectionOfTheNotEvaluableRowsKeepsTheClosedReasons() {
        var sealer = sealer(7);
        var body = all(ledgerWith(KEY_R1, 29, sealer), sealer);
        var masked = json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        assertEquals(PolicyInsightsObservedNarrower.UNDER_OBSERVATION_REASON, notEvaluable(masked, "I14").path("evidence").get(0).asText());
    }
}
