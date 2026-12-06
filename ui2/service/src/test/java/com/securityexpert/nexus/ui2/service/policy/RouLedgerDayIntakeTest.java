package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DailyRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.MemberFact;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;

/**
 * The ledger day intake (amendment step L5) over synthetic data: ROU-L1 (only ledger facts are kept), ROU-L2 (idempotency), ROU-L3 (a day and
 * a gateway the log itself names), ROU-L6 (rule key from the stable identity), ROU-L7 (member removal and re-add). The registry rules are the
 * contract's, run here on {@link InMemoryRouLedger}; the same rules on PostgreSQL are in {@code RouLedgerDayIntakePostgresTest}.
 */
class RouLedgerDayIntakeTest {
    static final String POLICY = "pol-synth-1";
    static final String RULE_1 = "11111111-1111-4111-8111-111111111111", RULE_2 = "22222222-2222-4222-8222-222222222222";
    static final String HEADER = "src,dst,port,proto,rule,gw,n,first,last\n";
    static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "rule", "rule",
        "device", "gw", "count", "n", "time", "first", "lastTime", "last");
    static final String D1 = "2026-11-20", D2 = "2026-11-21", D3 = "2026-11-22";

    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final Clock clock = Clock.fixed(Instant.parse("2026-11-25T10:00:00Z"), ZoneOffset.UTC);
    final RouLedgerDayIntake intake = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC);
    final List<String> recomputed = new ArrayList<>();
    PolicySnapshot snapshot;

    @BeforeEach void setUp() {
        snapshot = snapshot("PAN", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true));
        when(policies.find(POLICY)).thenAnswer(call -> Optional.ofNullable(snapshot));
        ledger.aliases.add(new GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null));
        ledger.aliases.add(new GatewayAlias("alias-0002", POLICY, "GW-LOG-2", "device-2", "actor", null));
        ledger.aliases.add(new GatewayAlias("alias-0003", POLICY, "GW-LOG-X", "device-not-enrolled", "actor", null));
        intake.setCoverageRecompute((actor, scope, day) -> recomputed.add(scope + "@" + day));
    }

    // ---- fixtures

    static Cell cell(String... ids) { return new Cell(List.of(ids), false); }
    static PolicyObject address(String id, String address) { return new PolicyObject(id, "OBJ-" + id, "address", List.of(), List.of("ipv4-address: " + address), "RESOLVED"); }
    static Map<String, PolicyObject> objects(boolean withHostB) {
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("hostA", address("hostA", "192.0.2.8"));
        objects.put("hostB", address("hostB", "192.0.2.10"));
        objects.put("pair", new PolicyObject("pair", "OBJ-pair", "group", withHostB ? List.of("hostA", "hostB") : List.of("hostA"), List.of(), "RESOLVED"));
        objects.put("port", new PolicyObject("port", "OBJ-port", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        return objects;
    }
    static Rule rule(String id, String uuid, String name, String source) {
        return new Rule(id, uuid, 1, name, true, cell(source), cell("any"), cell("port"), cell("any"), "allow", "Log", "",
            Map.of("from", List.of("any"), "to", List.of("any")));
    }
    static PolicySnapshot snapshot(String vendor, List<Rule> rules, Map<String, PolicyObject> objects) {
        var meta = new Metadata(POLICY, "src-1", "MGR-SYNTH", vendor, "container-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-20T00:00:00Z", "a1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC"), new Target("device-2", "FW-TANGO-05", "vsys1", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("sec-1", "Pre rules", "Shared", null, rules)), objects);
    }
    static String row(String src, String rule, String gateway, int count, String first, String last) {
        return src + ",198.51.100.8,443,tcp," + rule + "," + gateway + "," + count + "," + first + "," + last + "\n";
    }
    static String t(String day, String time) { return day + "T" + time + "Z"; }
    static InputStream csv(String text) { return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)); }
    RouLedgerDayIntake.Result ingest(String rows) throws Exception { return intake.ingest("actor-synth", POLICY, csv(HEADER + rows), MAPPING); }
    static String standardDay(String day, int a, int b) {
        return row("192.0.2.8", RULE_1, "GW-LOG-1", a, t(day, "01:00:00"), t(day, "02:00:00"))
            + row("192.0.2.10", RULE_1, "GW-LOG-1", b, t(day, "03:00:00"), t(day, "04:00:00"));
    }
    List<DailyRow> dailyOf(RouLedgerDayIntake.Result result) { return ledger.uploads.get(result.uploadId()).daily(); }
    static DailyRow daily(List<DailyRow> rows, Dimension dimension, String objectId) {
        return rows.stream().filter(r -> r.dimension() == dimension && r.objectId().equals(objectId)).findFirst().orElseThrow();
    }
    String ruleKey() { return RouLedgerRuleKeys.keyedRules(snapshot).keySet().iterator().next(); }

    // ---- what a day yields (ROU-L1: only ledger facts)

    @Test void aDayIsStoredAsLedgerFactsAndNothingOfTheFile() throws Exception {
        var result = ingest(standardDay(D1, 5, 3)
            + row("192.0.2.8", "00000000-0000-4000-8000-0000000000aa", "GW-LOG-1", 1, t(D1, "05:00:00"), t(D1, "05:00:00"))
            + row("192.0.2.8", "", "GW-LOG-1", 1, t(D1, "05:00:00"), t(D1, "05:00:00"))
            + row("192.0.2.8", RULE_1, "GW-LOG-9", 1, t(D1, "05:00:00"), t(D1, "05:00:00"))
            + row("192.0.2.8", RULE_1, "GW-LOG-1", 1, "not-a-time", "not-a-time"));
        assertEquals(Outcome.ACCEPTED, result.outcome());
        assertEquals(LocalDate.parse(D1), result.day());
        assertEquals(6, result.rows()); assertEquals(2, result.attributedRows()); assertEquals(1, result.unattributableRows());
        assertEquals(1, result.notInSnapshotRows());
        assertEquals(Map.of("GATEWAY_NOT_CONFIRMED", 1L, "TIME", 1L), result.invalidByReason());
        assertEquals(1, result.coveredGateways()); assertEquals(1, result.unresolvedGatewayValues());
        assertTrue(result.identityFactsRecorded());
        var rows = dailyOf(result);
        var rule = daily(rows, Dimension.RULE, "");
        assertEquals(8, rule.flowCount()); assertEquals(Instant.parse(t(D1, "01:00:00")), rule.firstSeen()); assertEquals(Instant.parse(t(D1, "04:00:00")), rule.lastSeen());
        assertEquals(5, daily(rows, Dimension.SOURCE, "hostA").flowCount()); assertEquals(3, daily(rows, Dimension.SOURCE, "hostB").flowCount());
        var pair = daily(rows, Dimension.SOURCE, "pair");
        assertEquals(8, pair.flowCount()); assertEquals(Instant.parse(t(D1, "01:00:00")), pair.firstSeen()); assertEquals(Instant.parse(t(D1, "04:00:00")), pair.lastSeen());
        assertEquals(8, daily(rows, Dimension.SERVICE, "port").flowCount());
        // ROU-L1: the registry row and the daily rows carry keys, counts and times; no gateway value, address, rule value or file text.
        var held = ledger.uploads.get(result.uploadId());
        String everything = held.upload().toString() + held.daily();
        for (String raw : List.of("192.0.2", "198.51.100", "GW-LOG", RULE_1, "src,dst", "198")) assertFalse(everything.contains(raw), raw);
        assertEquals(64, held.upload().digestSha256().length());
        assertEquals("actor-synth", ledger.actors.get(0));
        assertEquals(List.of("device-1"), held.upload().gatewaySet());
    }

    @Test void objectsAndRulesOfTheSnapshotBecomeLedgerIdentityFacts() throws Exception {
        ingest(standardDay(D1, 5, 3));
        String key = ruleKey();
        assertEquals(List.of(key), ledger.rules.keySet().stream().toList());
        assertEquals(LocalDate.parse(D1), ledger.rules.get(key).addedOn());
        assertFalse(ledger.rules.get(key).identityFallback());
        for (var member : List.of(new MemberFact(key, Dimension.SOURCE, "pair"), new MemberFact(key, Dimension.SOURCE, "hostA"),
                new MemberFact(key, Dimension.SOURCE, "hostB"), new MemberFact(key, Dimension.DESTINATION, "any"), new MemberFact(key, Dimension.SERVICE, "port"))) {
            assertEquals(LocalDate.parse(D1), ledger.members.get(member)[0], member.toString());
        }
    }

    @Test void rowsOfIpv6OrOtherProtocolsCountForTheRuleButAreSaidNotMatchable() throws Exception {
        var result = ingest(standardDay(D1, 5, 3) + "2001:db8::8,198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,4," + t(D1, "06:00:00") + "," + t(D1, "06:00:00") + "\n");
        assertEquals(12, daily(dailyOf(result), Dimension.RULE, "").flowCount());
        assertEquals(8, daily(dailyOf(result), Dimension.SOURCE, "pair").flowCount());
        assertEquals(1L, result.invalidByReason().get("OBJECT_NOT_MATCHABLE"));
    }

    // ---- ROU-L2: idempotency

    @Test void theSameDayTwiceIsAlreadyIngestedAndChangesNothing() throws Exception {
        var first = ingest(standardDay(D1, 5, 3));
        var rulesBefore = new ArrayList<>(ledger.rules.values());
        var membersBefore = ledger.members.size();
        var again = ingest(standardDay(D1, 5, 3));
        assertEquals(Outcome.ALREADY_INGESTED, again.outcome());
        assertEquals(first.uploadId(), again.uploadId());
        assertEquals(1, ledger.uploads.size());
        assertEquals(List.of(daily(dailyOf(first), Dimension.RULE, "")), List.of(daily(dailyOf(again), Dimension.RULE, "")));
        assertEquals(rulesBefore, new ArrayList<>(ledger.rules.values())); assertEquals(membersBefore, ledger.members.size());
        assertEquals(1, ledger.actors.size());
        assertEquals(List.of(POLICY + "@" + D1), recomputed, "no second recompute for an identical day");
    }

    @Test void aChangedDayOfTheSameGatewaysSupersedesAndReplacesTheDailyRows() throws Exception {
        var first = ingest(standardDay(D1, 5, 3));
        var second = ingest(standardDay(D1, 20, 10));
        assertEquals(Outcome.SUPERSEDED, second.outcome());
        assertEquals(1, ledger.uploads.size()); assertFalse(ledger.uploads.containsKey(first.uploadId()));
        assertEquals(30, daily(dailyOf(second), Dimension.RULE, "").flowCount());
        assertEquals(List.of(POLICY + "@" + D1, POLICY + "@" + D1), recomputed);
    }

    @Test void aDifferentOverlappingGatewaySetIsADayOverlapAndStoresNothing() throws Exception {
        ingest(standardDay(D1, 5, 3));
        var before = ledger.uploads.size();
        var overlapping = ingest(standardDay(D1, 5, 3) + row("192.0.2.8", RULE_1, "GW-LOG-2", 1, t(D1, "07:00:00"), t(D1, "07:00:00")));
        assertEquals(Outcome.DAY_OVERLAP, overlapping.outcome());
        assertEquals(before, ledger.uploads.size());
        assertNull(overlapping.uploadId());
        // A disjoint gateway set on the same day is another upload of that day.
        var disjoint = ingest(row("192.0.2.8", RULE_1, "GW-LOG-2", 2, t(D1, "07:00:00"), t(D1, "07:00:00")));
        assertEquals(Outcome.ACCEPTED, disjoint.outcome());
        assertEquals(2, ledger.uploads.size());
    }

    @Test void aDayOlderThanTheCorrectionWindowIsSealed() throws Exception {
        var result = ingest(standardDay("2026-10-01", 5, 3));
        assertEquals(Outcome.DAY_SEALED, result.outcome());
        assertTrue(ledger.uploads.isEmpty()); assertTrue(ledger.rules.isEmpty()); assertTrue(recomputed.isEmpty());
    }

    // ---- ROU-L3: the day, and gateways the log names

    @Test void aRowOutsideTheDayRefusesTheWholeUploadAndStoresNothing() throws Exception {
        var result = ingest(standardDay(D1, 5, 3) + row("192.0.2.8", RULE_1, "GW-LOG-1", 1, t(D2, "00:00:01"), t(D2, "00:00:02")));
        assertEquals(Outcome.DAY_MISMATCH, result.outcome()); assertEquals(1, result.dayMismatchRows());
        assertTrue(ledger.uploads.isEmpty()); assertTrue(ledger.rules.isEmpty()); assertTrue(ledger.members.isEmpty());
        var spanning = ingest(row("192.0.2.8", RULE_1, "GW-LOG-1", 1, t(D1, "23:30:00"), t(D2, "00:10:00")));
        assertEquals(Outcome.DAY_MISMATCH, spanning.outcome());
        assertTrue(ledger.uploads.isEmpty());
    }

    @Test void theLedgerTimeZoneCutsTheDay() throws Exception {
        var plusThree = new RouLedgerDayIntake(policies, ledger, clock, java.time.ZoneId.of("Europe/Istanbul"));
        // 22:30Z on D1 is 01:30 on D2 in UTC+3.
        var result = plusThree.ingest("actor-synth", POLICY, csv(HEADER + row("192.0.2.8", RULE_1, "GW-LOG-1", 1, t(D1, "22:30:00"), t(D1, "22:40:00"))), MAPPING);
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertEquals(LocalDate.parse(D2), result.day());
        assertEquals("Europe/Istanbul", ledger.uploads.get(result.uploadId()).upload().ledgerTimeZone());
    }

    @Test void aGatewayValueWithoutAnAliasCoversNothingAndItsRowsAreCountedNotAttributed() throws Exception {
        var none = ingest(row("192.0.2.8", RULE_1, "GW-LOG-9", 4, t(D1, "01:00:00"), t(D1, "02:00:00")));
        assertEquals(Outcome.NO_COVERED_GATEWAY, none.outcome());
        assertEquals(1, none.unresolvedGatewayValues()); assertEquals(0, none.coveredGateways());
        assertEquals(Map.of("GATEWAY_NOT_CONFIRMED", 1L), none.invalidByReason());
        assertTrue(ledger.uploads.isEmpty());
        // An alias to a device that is not enrolled for this policy covers nothing either.
        var notEnrolled = ingest(row("192.0.2.8", RULE_1, "GW-LOG-X", 4, t(D1, "01:00:00"), t(D1, "02:00:00")));
        assertEquals(Outcome.NO_COVERED_GATEWAY, notEnrolled.outcome()); assertEquals(1, notEnrolled.notEnrolledGatewayValues());
        assertTrue(ledger.uploads.isEmpty());
        // A file naming one confirmed and one unconfirmed gateway covers the confirmed one only; the other rows are not in the usage.
        var mixed = ingest(standardDay(D1, 5, 3) + row("192.0.2.8", RULE_1, "GW-LOG-9", 1000, t(D1, "05:00:00"), t(D1, "05:00:00")));
        assertEquals(Outcome.ACCEPTED, mixed.outcome()); assertEquals(1, mixed.coveredGateways());
        assertEquals(8, daily(dailyOf(mixed), Dimension.RULE, "").flowCount());
        assertEquals(List.of("device-1"), ledger.uploads.get(mixed.uploadId()).upload().gatewaySet());
    }

    @Test void aRowWithNoGatewayValueIsCountedAndNeverCoversAGateway() throws Exception {
        var result = ingest(standardDay(D1, 5, 3) + row("192.0.2.8", RULE_1, "", 1, t(D1, "05:00:00"), t(D1, "05:00:00")));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertEquals(1L, result.invalidByReason().get("GATEWAY_MISSING"));
        assertEquals(1, result.coveredGateways());
    }

    @Test void anUnreadableFileYieldsNoCoverageForAnyGatewayAndStoresNothing() throws Exception {
        var broken = ingest(standardDay(D1, 5, 3) + "\"unterminated,198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,1,x,y\n");
        assertEquals(Outcome.UNREADABLE, broken.outcome()); assertEquals(0, broken.coveredGateways());
        assertTrue(ledger.uploads.isEmpty()); assertTrue(ledger.rules.isEmpty());
        assertEquals(Outcome.UNREADABLE, ingest("").outcome());
        var derived = RouLedgerDayCoverage.derive(java.util.Set.of("device-1", "device-2"), List.of("GW-LOG-1"), v -> ledger.resolveAlias(POLICY, v), false);
        assertFalse(derived.readable()); assertTrue(derived.coveredGateways().isEmpty());
    }

    @Test void moreGatewayValuesThanAnyPolicyEnrolsIsLimitExceeded() throws Exception {
        StringBuilder rows = new StringBuilder();
        for (int i = 0; i <= RouLedgerDayIntake.MAX_GATEWAY_VALUES; i++) rows.append(row("192.0.2.8", RULE_1, "GW-MANY-" + i, 1, t(D1, "01:00:00"), t(D1, "01:00:01")));
        assertEquals(Outcome.LIMIT_EXCEEDED, ingest(rows.toString()).outcome());
        assertTrue(ledger.uploads.isEmpty());
    }

    // ---- a day split by gateway into several files, uploaded one after another (PO 2026-12-02)

    private static String gatewayPart(String gateway, int rows) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < rows; i++) out.append(row("192.0.2.8", RULE_1, gateway, 1, t(D1, "01:0" + i + ":00"), t(D1, "01:0" + i + ":30")));
        return out.toString();
    }

    @Test void twoGatewayPartsOfOneDayAreRecordedInOrderAndAThirdOverTheRowLimitIsRefusedWithTheSplitAdvice() throws Exception {
        var small = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC, 4);
        small.setCoverageRecompute((actor, scope, day) -> recomputed.add(scope + "@" + day));
        var first = small.ingest("actor-synth", POLICY, csv(HEADER + gatewayPart("GW-LOG-1", 3)), MAPPING);
        var second = small.ingest("actor-synth", POLICY, csv(HEADER + gatewayPart("GW-LOG-2", 4)), MAPPING);
        var tooLarge = small.ingest("actor-synth", POLICY, csv(HEADER + gatewayPart("GW-LOG-1", 5)), MAPPING);
        var last = small.ingest("actor-synth", POLICY, csv(HEADER + gatewayPart("GW-LOG-2", 2)), MAPPING);
        assertEquals(Outcome.ACCEPTED, first.outcome()); assertEquals(Outcome.ACCEPTED, second.outcome());
        assertEquals(Outcome.LIMIT_EXCEEDED, tooLarge.outcome());
        assertTrue(tooLarge.reason().contains(RouLedgerDayIntake.SPLIT_ADVICE), tooLarge.reason());
        assertTrue(tooLarge.reason().contains("split this day's export by gateway (origin) and upload the parts together"));
        assertNull(tooLarge.uploadId());
        // The refused part stored nothing and did not disturb the parts around it: the later part of GW-LOG-2 follows the supersede rule.
        assertEquals(Outcome.SUPERSEDED, last.outcome());
        assertEquals(2, ledger.uploads.size());
        assertTrue(ledger.uploads.containsKey(first.uploadId())); assertTrue(ledger.uploads.containsKey(last.uploadId()));
        assertFalse(ledger.uploads.containsKey(second.uploadId())); assertFalse(ledger.uploads.containsKey(tooLarge.uploadId() == null ? "none" : tooLarge.uploadId()));
        assertEquals(List.of(List.of("device-1"), List.of("device-2")), ledger.uploads.values().stream().map(held -> held.upload().gatewaySet()).toList());
        assertEquals(List.of(POLICY + "@" + D1, POLICY + "@" + D1, POLICY + "@" + D1), recomputed);
    }

    @Test void aRowLimitRefusalNamesTheSplitAdviceAndKeepsTheWordsOfTheLimit() throws Exception {
        var small = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC, 2);
        var result = small.ingest("actor-synth", POLICY, csv(HEADER + gatewayPart("GW-LOG-1", 3)), MAPPING);
        assertEquals(Outcome.LIMIT_EXCEEDED, result.outcome());
        assertTrue(result.reason().startsWith("LIMIT_EXCEEDED: ROWS"), result.reason());
        assertTrue(result.reason().endsWith(RouLedgerDayIntake.SPLIT_ADVICE), result.reason());
        assertTrue(ledger.uploads.isEmpty());
    }

    @Test void refusalsBeforeAnyRead() throws Exception {
        assertEquals(Outcome.POLICY_NOT_FOUND, intake.ingest("a", "no-such-policy", csv(HEADER), MAPPING).outcome());
        var noGateway = new HashMap<>(MAPPING); noGateway.remove("device");
        assertEquals(Outcome.MAPPING_INCOMPLETE, intake.ingest("a", POLICY, csv(HEADER + standardDay(D1, 1, 1)), noGateway).outcome());
        var badColumn = new HashMap<>(MAPPING); badColumn.put("rule", "nope");
        assertEquals(Outcome.MAPPING_INCOMPLETE, intake.ingest("a", POLICY, csv(HEADER + standardDay(D1, 1, 1)), badColumn).outcome());
        snapshot = snapshot("ASA", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true));
        assertEquals(Outcome.VENDOR_NOT_EVALUABLE, ingest(standardDay(D1, 1, 1)).outcome());
        assertTrue(ledger.uploads.isEmpty());
    }

    // ---- the coverage hook (G1455)

    @Test void theCoverageRecomputeRunsForTheDayAfterAnAcceptedOrSupersededUpload() throws Exception {
        ingest(standardDay(D1, 5, 3));
        ingest(standardDay(D2, 5, 3));
        assertEquals(List.of(POLICY + "@" + D1, POLICY + "@" + D2), recomputed);
        ingest(standardDay(D2, 5, 3));
        assertEquals(2, recomputed.size());
    }

    @Test void aFailingRecomputeIsReportedAndDoesNotUndoTheUpload() throws Exception {
        intake.setCoverageRecompute((actor, scope, day) -> { throw new IllegalStateException("synthetic"); });
        var result = ingest(standardDay(D1, 5, 3));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertFalse(result.coverageRecomputed()); assertTrue(result.identityFactsRecorded());
        assertEquals(1, ledger.uploads.size());
    }

    // ---- ROU-L6: the rule key is the stable identity

    @Test void aRecreatedRuleGetsANewKeyAndNoHistory() throws Exception {
        ingest(standardDay(D1, 5, 3));
        String oldKey = ruleKey();
        // The rule is deleted and created again under the same name: a new uuid.
        snapshot = snapshot("PAN", List.of(rule("r1", RULE_2, "RULE-SYNTH-1", "pair")), objects(true));
        String newKey = ruleKey();
        assertNotEquals(oldKey, newKey);
        var day2 = ingest(row("192.0.2.8", RULE_2, "GW-LOG-1", 2, t(D2, "01:00:00"), t(D2, "01:30:00"))
            // The log still names the removed rule by its old identity: that is not this rule.
            + row("192.0.2.8", RULE_1, "GW-LOG-1", 50, t(D2, "02:00:00"), t(D2, "02:30:00")));
        assertEquals(Outcome.ACCEPTED, day2.outcome()); assertEquals(1, day2.notInSnapshotRows());
        assertEquals(2, daily(dailyOf(day2), Dimension.RULE, "").flowCount());
        assertEquals(List.of(newKey), dailyOf(day2).stream().map(DailyRow::ruleKey).distinct().toList());
        // The old key keeps its history untouched and is marked removed; the new key starts with nothing before day 2.
        assertEquals(LocalDate.parse(D2), ledger.rules.get(oldKey).removedOn()); assertNull(ledger.rules.get(newKey).removedOn());
        assertEquals(LocalDate.parse(D2), ledger.rules.get(newKey).addedOn());
        List<UsageRow> oldUsage = ledger.usage(POLICY, oldKey); List<UsageRow> newUsage = ledger.usage(POLICY, newKey);
        assertEquals(8, oldUsage.stream().filter(u -> u.dimension() == Dimension.RULE).findFirst().orElseThrow().flowCount());
        assertEquals(1, newUsage.stream().filter(u -> u.dimension() == Dimension.RULE).findFirst().orElseThrow().daysSeen());
        assertEquals(2, newUsage.stream().filter(u -> u.dimension() == Dimension.RULE).findFirst().orElseThrow().flowCount());
    }

    @Test void theKeyFollowsTheVendorsStableIdentityAndANameFallbackIsFlagged() {
        var movedRule = rule("another-position", RULE_1, "RULE-SYNTH-RENAMED", "pair");
        var original = RouLedgerRuleKeys.keyedRules(snapshot("PAN", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true)));
        var renamed = RouLedgerRuleKeys.keyedRules(snapshot("PAN", List.of(movedRule), objects(true)));
        assertEquals(original.keySet(), renamed.keySet(), "a rename or a move with the same uuid is the same rule");
        var byName = RouLedgerRuleKeys.keyedRules(snapshot("PAN", List.of(rule("r9", "", "RULE-SYNTH-9", "pair")), objects(true)));
        assertEquals(1, byName.size()); assertTrue(byName.values().iterator().next().keyed().identityFallback());
        assertTrue(RouLedgerRuleKeys.keyedRules(snapshot("PAN", List.of(rule("r9", "", "", "pair")), objects(true))).isEmpty());
        assertTrue(RouLedgerRuleKeys.keyedRules(snapshot("ASA", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true))).isEmpty(), "ASA has no key");
        assertFalse(RouLedgerRuleKeys.evaluable("ASA")); assertTrue(RouLedgerRuleKeys.evaluable("CP"));
        var cp = RouLedgerRuleKeys.keyedRules(snapshot("CP", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true)));
        assertNotEquals(original.keySet(), cp.keySet(), "the vendor is part of the key");
        assertTrue(RouLedgerRuleKeys.keyedRules(snapshot("CP", List.of(rule("r1", "", "RULE-SYNTH-1", "pair")), objects(true))).isEmpty(), "a Check Point rule without a uid has no key");
    }

    // ---- ROU-L6: one key for the writer and for every reader (the day upload shows up in the rule table and the drawer)

    static Rule fgtRule(String id, String uuid, String name) { return rule(id, uuid, name, "pair"); }

    /** Runs one day for {@code snapshot}'s vendor, then reads the rule through the rule table and the drawer on the same ledger. */
    void roundTrip(String rulesValue, String ruleId, boolean fallbackKey) throws Exception {
        var coverage = new RouCoverageService(ledger, policies::find, (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        intake.setCoverageRecompute(coverage::recomputeDay);
        var result = ingest(row("192.0.2.8", rulesValue, "GW-LOG-1", 5, t(D1, "01:00:00"), t(D1, "02:00:00"))
            + row("192.0.2.10", rulesValue, "GW-LOG-1", 3, t(D1, "03:00:00"), t(D1, "04:00:00")));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertEquals(2, result.attributedRows());
        String key = ruleKey();
        assertEquals(RouRuleKeys.of(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow(), key);
        assertFalse(ledger.usage(POLICY, key).isEmpty(), "usage rows are stored under the key the readers ask for");
        assertFalse(ledger.coverage(POLICY, key).isEmpty(), "coverage rows are stored under the same key");
        var view = new RouRuleLedgerView(ledger, coverage, id -> Optional.of(snapshot));
        var seen = view.rules(POLICY, List.of(ruleId)).get(0);
        assertEquals(RouRuleLedgerView.State.SEEN, seen.state());
        assertEquals(8, seen.flowCount()); assertEquals(1, seen.daysSeen());
        assertEquals(Instant.parse(t(D1, "04:00:00")), seen.lastSeen());
        assertEquals(fallbackKey, seen.identityFallback());
        var drawer = new RouLedgerRuleDetail(ledger, coverage).detail(snapshot, ruleId).orElseThrow();
        assertEquals(fallbackKey, drawer.get("identityFallback"));
        @SuppressWarnings("unchecked") var members = (List<Map<String, Object>>) drawer.get("members");
        var hostA = members.stream().filter(m -> m.get("dimension").equals("source") && m.get("objectId").equals("hostA")).findFirst().orElseThrow();
        assertEquals("USED", hostA.get("ledgerState"), "the drawer finds the member rows of the rule");
    }

    @Test void aFortiGateDayUploadShowsInTheRuleTableAndTheDrawer() throws Exception {
        snapshot = snapshot("FGT", List.of(fgtRule("fgt-ref-d1-root-7", "uuid-a", "RULE-SYNTH-1")), objects(true));
        roundTrip("fgt-ref-d1-root-7", "fgt-ref-d1-root-7", false);
    }

    @Test void aPaloAltoNameFallbackDayUploadShowsInTheRuleTableAndTheDrawer() throws Exception {
        // The section id differs from its source (the rulebase phase): the writer once keyed on the id, the readers on the source.
        snapshot = snapshot("PAN", List.of(rule("r9", "", "RULE-SYNTH-9", "pair")), objects(true));
        roundTrip("RULE-SYNTH-9", "r9", true);
    }

    @Test void aFortiGateRuleWithoutAUuidOrAnIdHasNoKeyAndItsRowsAreUnattributable() throws Exception {
        snapshot = snapshot("FGT", List.of(fgtRule("fgt-ref-d1-root-7", "", "RULE-SYNTH-1")), objects(true));
        assertTrue(RouLedgerRuleKeys.keyedRules(snapshot).isEmpty());
        var result = ingest(row("192.0.2.8", "fgt-ref-d1-root-7", "GW-LOG-1", 5, t(D1, "01:00:00"), t(D1, "02:00:00")));
        assertEquals(Outcome.ACCEPTED, result.outcome());
        assertEquals(0, result.attributedRows()); assertEquals(1, result.unattributableRows());
    }

    // ---- ROU-L7: a removed member keeps its history; a re-added member restarts memberSince

    @Test void aRemovedMemberKeepsItsHistoryAndAReAddedMemberRestartsMemberSince() throws Exception {
        ingest(standardDay(D1, 5, 3));
        String key = ruleKey();
        var hostB = new MemberFact(key, Dimension.SOURCE, "hostB");
        assertEquals(LocalDate.parse(D1), ledger.members.get(hostB)[0]);
        // Day 2: hostB leaves the group.
        snapshot = snapshot("PAN", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(false));
        ingest(row("192.0.2.8", RULE_1, "GW-LOG-1", 2, t(D2, "01:00:00"), t(D2, "01:10:00")));
        assertEquals(LocalDate.parse(D2), ledger.members.get(hostB)[1]);
        UsageRow removed = usage(key, hostB);
        assertTrue(removed.memberRemoved()); assertEquals(3, removed.flowCount());
        assertEquals(Instant.parse(t(D1, "04:00:00")), removed.lastSeen()); assertEquals(LocalDate.parse(D1), removed.memberSince());
        // Day 3: hostB is back in the group.
        snapshot = snapshot("PAN", List.of(rule("r1", RULE_1, "RULE-SYNTH-1", "pair")), objects(true));
        ingest(row("192.0.2.8", RULE_1, "GW-LOG-1", 2, t(D3, "01:00:00"), t(D3, "01:10:00")));
        UsageRow back = usage(key, hostB);
        assertFalse(back.memberRemoved()); assertEquals(LocalDate.parse(D3), back.memberSince());
        assertEquals(Instant.parse(t(D1, "04:00:00")), back.lastSeen(), "the last seen of the first membership is kept");
        assertEquals(3, back.flowCount());
    }

    @Test void aSnapshotWithCollectionFailuresRemovesNothing() throws Exception {
        ingest(standardDay(D1, 5, 3));
        String key = ruleKey();
        var incomplete = snapshot("PAN", List.of(), objects(true));
        snapshot = new PolicySnapshot(incomplete.metadata(), incomplete.sections(), incomplete.objects(),
            List.of(new PolicySnapshot.CollectionFailure("ref", "COLLECTION_FAILED", "rulebase", 0)));
        var result = ingest(row("192.0.2.8", RULE_1, "GW-LOG-1", 2, t(D2, "01:00:00"), t(D2, "01:10:00")));
        assertEquals(Outcome.ACCEPTED, result.outcome());
        assertNull(ledger.rules.get(key).removedOn());
    }

    UsageRow usage(String key, MemberFact fact) {
        return ledger.usage(POLICY, key).stream().filter(u -> u.dimension() == fact.dimension() && u.objectId().equals(fact.objectId())).findFirst().orElseThrow();
    }
}
