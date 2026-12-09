package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZA;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZC;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panRule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSnapshot;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberFacts.Ledger;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * ROU ledger L9: the I13 findings reach the Insights endpoint from the usage ledger (amendment section 12; ROU-L5, ROU-L8,
 * ROU-L9; D1 = 90 covered days). Synthetic ledger rows and a synthetic Palo Alto package only; nothing here is
 * real-environment evidence.
 */
class PolicyInsightsUnusedMemberWiringTest {
    static final LocalDate TODAY = LocalDate.parse("2026-11-30");
    static final PolicySnapshot SNAPSHOT = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
        panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", Map.of()),
        panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p2", Map.of())));
    static final String KEY_R1 = PolicySnapshot.ref("pan", SNAPSHOT.metadata().id(), "uuid-r1");
    static final String KEY_R2 = PolicySnapshot.ref("pan", SNAPSHOT.metadata().id(), "uuid-r2");
    static final LocalDate SINCE = TODAY.minusDays(200);

    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static Instant at(LocalDate day) { return day.atStartOfDay(ZoneOffset.UTC).toInstant(); }

    static UsageRow rule(String key, long flows) {
        return new UsageRow(key, Dimension.RULE, "", at(SINCE), at(TODAY.minusDays(1)), flows, 150, SINCE, null, false);
    }
    static UsageRow member(String key, Dimension dimension, String objectId, LocalDate lastSeen, LocalDate memberSince) {
        return new UsageRow(key, dimension, objectId, lastSeen == null ? null : at(SINCE), lastSeen == null ? null : at(lastSeen), lastSeen == null ? 0 : 5, lastSeen == null ? 0 : 3,
            memberSince, null, false);
    }
    /** {@code days} consecutive rule-days of {@code word}, the last one the day before {@code today}. */
    static List<CoverageRow> days(String key, CoverageWord word, int days, LocalDate last) {
        List<CoverageRow> rows = new ArrayList<>();
        for (int i = 0; i < days; i++) rows.add(new CoverageRow(key, last.minusDays(i), word, word == CoverageWord.PARTIAL_GATEWAYS ? 1 : 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        return rows;
    }

    /** A ledger that answers from lists; counts the coverage reads so a skipped read can be proven. */
    static final class Fake implements Ledger {
        final List<UsageRow> usage = new ArrayList<>();
        final List<CoverageRow> coverage = new ArrayList<>();
        final List<String> coverageReads = new ArrayList<>();
        @Override public List<UsageRow> usage(String scope) { return List.copyOf(usage); }
        @Override public List<CoverageRow> coverage(String scope, String ruleKey) {
            coverageReads.add(ruleKey);
            return coverage.stream().filter(c -> c.ruleKey().equals(ruleKey)).toList();
        }
    }

    static PolicyInsightsUnusedMemberFacts.Result build(Fake ledger) {
        return PolicyInsightsUnusedMemberFacts.build(SNAPSHOT, ledger, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
    }

    /** A rule with traffic whose member was last seen long ago and is covered for {@code covered} days since. */
    static Fake ledgerWith(int covered) {
        var ledger = new Fake();
        LocalDate lastSeen = TODAY.minusDays(covered + 1);
        ledger.usage.add(rule(KEY_R1, 40));
        ledger.usage.add(member(KEY_R1, Dimension.SOURCE, "obj-echo-07", lastSeen, SINCE));
        ledger.coverage.addAll(days(KEY_R1, CoverageWord.COVERED, covered, TODAY.minusDays(1)));
        return ledger;
    }

    @Test void ninetyCoveredNotSeenDaysGiveOneI13AndEightyNineGiveNone() {
        var at90 = build(ledgerWith(90));
        assertFalse(at90.unreadable());
        assertEquals(1, at90.items().size());
        var item = at90.items().get(0);
        assertEquals("r1", item.ruleId());
        assertEquals(Dimension.SOURCE, item.dimension());
        assertEquals("obj-echo-07", item.finding().objectId());
        assertEquals(90, item.finding().notSeenCoveredDays());
        assertEquals(90, item.finding().coveredDays());
        assertEquals(TODAY.minusDays(91), item.finding().windowFrom(), "the window starts at the last seen day");
        assertEquals(TODAY.minusDays(1), item.finding().windowTo());
        assertTrue(build(ledgerWith(89)).items().isEmpty(), "89 covered days is Under observation: no insight");
        assertTrue(build(ledgerWith(150)).items().size() == 1);
    }

    @Test void onlyCoveredDaysCountAndTheGapsAreCarried() {
        var ledger = ledgerWith(89);
        // Ten days older than the covered ones: not covering words, so they never count toward D1 (ROU-L8) and are named as gaps.
        ledger.coverage.addAll(days(KEY_R1, CoverageWord.PARTIAL_GATEWAYS, 10, TODAY.minusDays(90)));
        ledger.usage.set(1, member(KEY_R1, Dimension.SOURCE, "obj-echo-07", TODAY.minusDays(120), SINCE));
        assertTrue(build(ledger).items().isEmpty(), "89 covered days plus 10 uncovered days is still under D1");
        ledger.coverage.add(new CoverageRow(KEY_R1, TODAY.minusDays(100), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
        var items = build(ledger).items();
        assertEquals(1, items.size());
        assertEquals(90, items.get(0).finding().notSeenCoveredDays());
        assertEquals(Map.of("PARTIAL_GATEWAYS", 10), items.get(0).finding().coverageGaps());
    }

    @Test void theLastSeenDayAndDaysBeforeMemberSinceAreNotCounted() {
        var ledger = new Fake();
        ledger.usage.add(rule(KEY_R1, 40));
        // Covered for 100 days, but the member joined the rule 60 days ago: 60 counted days, not 100.
        ledger.usage.add(member(KEY_R1, Dimension.DESTINATION, "obj-echo-08", null, TODAY.minusDays(60)));
        // Covered 100 days; seen on the 20th covered day back: only the 19 later days count.
        ledger.usage.add(member(KEY_R1, Dimension.SERVICE, "obj-echo-09", TODAY.minusDays(20), SINCE));
        ledger.coverage.addAll(days(KEY_R1, CoverageWord.COVERED, 100, TODAY.minusDays(1)));
        assertTrue(build(ledger).items().isEmpty());
        var m = PolicyInsightsUnusedMemberFacts.member(ledger.usage.get(2), ledger.coverage.stream().map(CoverageRow::day).toList(), null);
        assertEquals(PolicyInsightsUnusedMember.MemberState.NOT_SEEN, m.state());
        assertEquals(19, m.notSeenCoveredDays());
    }

    @Test void missingLedgerRowsGiveNoI13AndNoCoverageRead() {
        var empty = new Fake();
        // No usage rows is "not evaluated", never "evaluated, nothing found".
        assertTrue(build(empty).items().isEmpty());
        assertEquals(PolicyInsightsUnusedMemberFacts.LEDGER_EMPTY, build(empty).notEvaluable());
        // A rule the ledger holds no rows for: no key match.
        var other = new Fake();
        other.usage.add(rule("a-key-no-rule-has", 10));
        assertTrue(build(other).items().isEmpty());
        assertTrue(other.coverageReads.isEmpty());
        // Usage rows but no coverage rows: no covered day, no I13.
        var noCoverage = ledgerWith(120);
        noCoverage.coverage.clear();
        assertTrue(build(noCoverage).items().isEmpty());
        // A member without memberSince has no observation clock: UNKNOWN, never NOT_SEEN.
        var noClock = ledgerWith(120);
        noClock.usage.set(1, member(KEY_R1, Dimension.SOURCE, "obj-echo-07", TODAY.minusDays(121), null));
        assertTrue(build(noClock).items().isEmpty());
        // A rule without traffic evidence, a removed member and a rule that is too young are never read for coverage.
        var silent = ledgerWith(120);
        silent.usage.set(0, rule(KEY_R1, 0));
        assertTrue(build(silent).items().isEmpty());
        assertTrue(silent.coverageReads.isEmpty());
        var removed = ledgerWith(120);
        removed.usage.set(1, new UsageRow(KEY_R1, Dimension.SOURCE, "obj-echo-07", at(SINCE), at(TODAY.minusDays(121)), 5, 3, SINCE, TODAY.minusDays(5), true));
        assertTrue(build(removed).items().isEmpty());
        assertTrue(removed.coverageReads.isEmpty());
        var young = ledgerWith(120);
        young.usage.set(1, member(KEY_R1, Dimension.SOURCE, "obj-echo-07", null, TODAY.minusDays(30)));
        assertTrue(build(young).items().isEmpty());
        assertTrue(young.coverageReads.isEmpty());
    }

    @Test void aRuleThatDoesNotLogNeverGivesI13() {
        for (var word : List.of(CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN)) {
            var ledger = ledgerWith(120);
            ledger.coverage.add(new CoverageRow(KEY_R1, TODAY, word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
            assertTrue(build(ledger).items().isEmpty(), word.name());
        }
    }

    @Test void aRuleWithoutALedgerKeyAndAnUnsupportedVendorGiveNoI13() {
        var ledger = ledgerWith(120);
        var noKeys = PolicyInsightsUnusedMemberFacts.build(SNAPSHOT, ledger, (s, sec, r) -> java.util.Optional.empty(), TODAY);
        assertTrue(noKeys.items().isEmpty());
        assertEquals(PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, noKeys.notEvaluable());
        assertNull(noKeys.notEvaluableRules(), "no rule has a key: the whole package");
        for (String vendor : List.of("ASA", "FGT")) {
            var snapshot = PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor);
            assertEquals(PolicyInsightsUnusedMemberFacts.Result.NONE,
                PolicyInsightsUnusedMemberFacts.build(snapshot, ledger, (s, sec, r) -> java.util.Optional.of(KEY_R1), TODAY), vendor);
        }
        // A Palo Alto rule without a uuid has no ledger key here (the name-fallback key needs the phase).
        var uuidless = new PolicySnapshot.Rule("r9", null, 9, "OBJ-RULE-r9", true, SNAPSHOT.sections().get(0).rules().get(0).source(),
            SNAPSHOT.sections().get(0).rules().get(0).destination(), SNAPSHOT.sections().get(0).rules().get(0).service(),
            SNAPSHOT.sections().get(0).rules().get(0).application(), "allow", "start=no, end=yes", "", Map.of());
        assertTrue(PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(SNAPSHOT, SNAPSHOT.sections().get(0), uuidless).isEmpty());
        assertTrue(PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(SNAPSHOT, SNAPSHOT.sections().get(0), SNAPSHOT.sections().get(0).rules().get(0)).isPresent());
    }

    @Test void anUnreadableLedgerIsReportedNotHidden() {
        var failing = new Ledger() {
            @Override public List<UsageRow> usage(String scope) { throw new IllegalStateException("down"); }
            @Override public List<CoverageRow> coverage(String scope, String ruleKey) { throw new IllegalStateException("down"); }
        };
        var result = PolicyInsightsUnusedMemberFacts.build(SNAPSHOT, failing, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
        assertTrue(result.unreadable());
        assertTrue(result.items().isEmpty());
    }

    @Test void aFailureAfterAFindingReturnsNoPartialItems() {
        var inner = ledgerWith(120);
        var failingCoverage = new Ledger() {
            @Override public List<UsageRow> usage(String scope) { return inner.usage(scope); }
            @Override public List<CoverageRow> coverage(String scope, String ruleKey) { throw new IllegalStateException("down"); }
        };
        var result = PolicyInsightsUnusedMemberFacts.build(SNAPSHOT, failingCoverage, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
        assertTrue(result.unreadable());
        assertTrue(result.items().isEmpty());
        var twoRules = ledgerWith(120);
        var flaky = new Ledger() {
            int reads;
            @Override public List<UsageRow> usage(String scope) { return twoRules.usage(scope); }
            @Override public List<CoverageRow> coverage(String scope, String ruleKey) {
                if (reads++ > 0) throw new IllegalStateException("down");
                return twoRules.coverage(scope, ruleKey);
            }
        };
        var partial = PolicyInsightsUnusedMemberFacts.build(SNAPSHOT, flaky, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
        assertFalse(partial.unreadable() && !partial.items().isEmpty(), "never findings next to a failure");
    }

    /** A ledger repository that serves a {@link Fake} through the two read methods and refuses everything else (no write is ever called). */
    static RouLedgerRepository repositoryOf(Fake fake) {
        return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(), new Class<?>[] {RouLedgerRepository.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "usage" -> fake.usage((String) args[0]);
                case "coverage" -> fake.coverage((String) args[0], (String) args[1]);
                // The Insights read path reads the observed value sets for I14 as well; this fixture stores none.
                case "uploadsSince", "valueSets" -> List.of();
                default -> throw new AssertionError("the Insights read path called " + method.getName());
            });
    }

    PolicyQueryService serviceWith(Fake fake) {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        query.useLedger(repositoryOf(fake), PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, Clock.fixed(at(TODAY.plusDays(0)), ZoneOffset.UTC));
        return query;
    }
    JsonNode json(Object body) { return mapper.valueToTree(body); }

    @Test void theInsightsEndpointEmitsI13AtNinetyDaysNotAtEightyNine() {
        var at90 = json(serviceWith(ledgerWith(90)).insights(SNAPSHOT, 0, "", "", 90).body());
        assertEquals(1, at90.path("byType").path("I13").asInt());
        var rows = json(serviceWith(ledgerWith(90)).insights(SNAPSHOT, 0, "I13", "", 90).body());
        assertEquals(1, rows.path("total").asInt());
        var row = rows.path("insights").get(0);
        assertEquals("I13", row.path("insightType").asText());
        assertEquals("SUPPORTED", row.path("evidenceGrade").asText());
        assertEquals("r1", row.path("rules").get(0).path("ruleId").asText());
        assertEquals("obj-echo-07", row.path("objectIds").get(0).asText());
        assertEquals(PolicyInsightsUnusedMember.EVIDENCE, row.path("evidence").get(0).asText());
        assertEquals(PolicyInsightsUnusedMember.PROPOSAL, row.path("evidence").get(1).asText());
        assertEquals(90, row.path("counter").path("notSeenCoveredDays").asInt());
        assertEquals(90, row.path("counter").path("coveredDays").asInt());
        assertEquals("source", row.path("counter").path("dimension").asText());
        assertEquals(0, row.path("insightCaveats").size(), "a SUPPORTED insight claims no install state");
        assertEquals("NONE", row.path("raiseTo").path("insightNeeds").asText());
        assertEquals(1, json(serviceWith(ledgerWith(90)).insights(SNAPSHOT, 0, "", "SUPPORTED", 90).body()).path("byType").path("I13").asInt());

        assertEquals(0, json(serviceWith(ledgerWith(89)).insights(SNAPSHOT, 0, "", "", 90).body()).path("byType").path("I13").asInt());
        assertEquals(0, json(serviceWith(ledgerWith(89)).insights(SNAPSHOT, 0, "I13", "", 90).body()).path("total").asInt());

        var detail = json(serviceWith(ledgerWith(90)).insightDetail(SNAPSHOT, row.path("insightId").asText(), 90).orElseThrow().body());
        assertEquals("I13", detail.path("insight").path("insightType").asText());
    }

    @Test void theAiViewProjectionKeepsTheGradeTheCountsAndTheContractWording() {
        var body = json(serviceWith(ledgerWith(90)).insights(SNAPSHOT, 0, "I13", "", 90).body());
        var masked = json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        var row = masked.path("insights").get(0);
        assertEquals("I13", row.path("insightType").asText());
        assertEquals("SUPPORTED", row.path("evidenceGrade").asText());
        assertEquals(PolicyInsightsUnusedMember.EVIDENCE, row.path("evidence").get(0).asText());
        assertEquals(PolicyInsightsUnusedMember.PROPOSAL, row.path("evidence").get(1).asText());
        assertEquals(90, row.path("counter").path("notSeenCoveredDays").asInt());
        assertEquals("source", row.path("counter").path("dimension").asText());
        assertEquals(body.path("insights").get(0).path("counter").path("rangeEnd").asText(), row.path("counter").path("rangeEnd").asText());
        assertFalse(row.path("counter").path("rangeEnd").asText().isEmpty());
        assertFalse(masked.toString().contains("OBJ-RULE-"));
    }

    @Test void anUnreadableLedgerShowsI13AsNotEvaluableOnTheEndpoint() {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        var failing = (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(), new Class<?>[] {RouLedgerRepository.class},
            (proxy, method, args) -> { throw new IllegalStateException("down"); });
        query.useLedger(failing, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, Clock.fixed(at(TODAY), ZoneOffset.UTC));
        var body = json(query.insights(SNAPSHOT, 0, "", "", 90).body());
        assertEquals(0, body.path("byType").path("I13").asInt());
        boolean named = false;
        for (JsonNode n : body.path("notEvaluable")) if ("I13".equals(n.path("insightType").asText())) {
            named = true;
            assertEquals("NOT_EVALUABLE", n.path("evidenceGrade").asText());
            assertEquals(PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE, n.path("evidence").get(0).asText());
        }
        assertTrue(named, "a ledger read failure never reads as 'no I13'");
    }

    @Test void withoutALedgerNoI13AppearsAndTheTypeIsKnown() {
        assertTrue(PolicyInsights.TYPES.contains("I13"));
        assertTrue(PolicyInsights.TYPES.contains("I14"));
        var body = json(new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).insights(SNAPSHOT, 0, "", "", 90).body());
        assertEquals(0, body.path("byType").path("I13").asInt());
        assertTrue(body.path("byType").has("I13"));
    }

    @Test void anEmptyLedgerShowsI13AsNotEvaluableOnTheEndpoint() {
        var body = json(serviceWith(new Fake()).insights(SNAPSHOT, 0, "", "", 90).body());
        boolean named = false;
        for (JsonNode n : body.path("notEvaluable")) if ("I13".equals(n.path("insightType").asText())) {
            named = true;
            assertEquals("NOT_EVALUABLE", n.path("evidenceGrade").asText());
            assertEquals(PolicyInsightsUnusedMemberFacts.LEDGER_EMPTY, n.path("evidence").get(0).asText());
        }
        assertTrue(named, "an empty ledger never reads as 'no I13'");
    }

    // ---- Check Point: the key is the one the ledger writer used (RouLedgerRuleKeys.key) ----

    static PolicySnapshot cpSnapshot(PolicySnapshot.Rule... rules) {
        return PolicyHygieneTest.sections("CP", PolicyHygieneTest.cpSection("sec-1", null, rules));
    }
    static PolicySnapshot.Rule cpRuleWithUid(String id, String uid) {
        var r = PolicyHygieneTest.cpRule(id, "Accept");
        return new PolicySnapshot.Rule(r.id(), uid, r.number(), r.name(), r.enabled(), r.source(), r.destination(), r.service(), r.application(),
            r.action(), r.log(), r.comment(), r.extras());
    }
    static final PolicySnapshot CP = cpSnapshot(cpRuleWithUid("c1", "uid-a"), cpRuleWithUid("c2", "uid-b"));
    static final String CP_KEY_A = PolicySnapshot.ref("cp", CP.metadata().id(), "uid-a");
    static final String CP_KEY_B = PolicySnapshot.ref("cp", CP.metadata().id(), "uid-b");

    static Fake cpLedgerWith(String key, int covered) {
        var ledger = new Fake();
        ledger.usage.add(rule(key, 40));
        ledger.usage.add(member(key, Dimension.SOURCE, "obj-echo-07", TODAY.minusDays(covered + 1), SINCE));
        ledger.coverage.addAll(days(key, CoverageWord.COVERED, covered, TODAY.minusDays(1)));
        return ledger;
    }
    static PolicyInsightsUnusedMemberFacts.Result buildCp(PolicySnapshot snapshot, Fake ledger) {
        return PolicyInsightsUnusedMemberFacts.build(snapshot, ledger, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
    }

    @Test void aCheckPointRuleWithTrafficAndNinetyCoveredNotSeenDaysGivesI13() {
        var at90 = buildCp(CP, cpLedgerWith(CP_KEY_A, 90));
        assertFalse(at90.unreadable());
        assertNull(at90.notEvaluable(), "both rules have a uid: every rule is evaluated");
        assertEquals(1, at90.items().size());
        var item = at90.items().get(0);
        assertEquals("c1", item.ruleId());
        assertEquals(Dimension.SOURCE, item.dimension());
        assertEquals("obj-echo-07", item.finding().objectId());
        assertEquals(90, item.finding().notSeenCoveredDays());
        assertTrue(buildCp(CP, cpLedgerWith(CP_KEY_A, 89)).items().isEmpty(), "D1: 89 covered days is under observation");
        assertEquals("c2", buildCp(CP, cpLedgerWith(CP_KEY_B, 120)).items().get(0).ruleId());
    }

    @Test void aCheckPointRuleWithoutAUidIsKeylessAndCounted() {
        var snapshot = cpSnapshot(cpRuleWithUid("c1", "uid-a"), cpRuleWithUid("c2", null), cpRuleWithUid("c3", ""), cpRuleWithUid("c4", "  "));
        var result = buildCp(snapshot, cpLedgerWith(CP_KEY_A, 120));
        assertEquals(1, result.items().size(), "the keyed rule is still evaluated");
        assertEquals("c1", result.items().get(0).ruleId());
        assertEquals(PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, result.notEvaluable());
        assertEquals(3, result.notEvaluableRules(), "the keyless rules are counted, never read as 'nothing found'");
        var none = buildCp(cpSnapshot(cpRuleWithUid("c2", null)), cpLedgerWith(CP_KEY_A, 120));
        assertTrue(none.items().isEmpty());
        assertEquals(PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, none.notEvaluable());
        assertNull(none.notEvaluableRules(), "no rule has a key: the whole package");
    }

    @Test void twoCheckPointRulesWithOneUidGiveNeither() {
        var snapshot = cpSnapshot(cpRuleWithUid("c1", "uid-a"), cpRuleWithUid("c2", "uid-a"), cpRuleWithUid("c3", "uid-b"));
        var ledger = cpLedgerWith(CP_KEY_A, 120);
        ledger.usage.addAll(cpLedgerWith(CP_KEY_B, 120).usage);
        ledger.coverage.addAll(cpLedgerWith(CP_KEY_B, 120).coverage);
        var result = buildCp(snapshot, ledger);
        assertEquals(List.of("c3"), result.items().stream().map(i -> i.ruleId()).toList(), "the duplicated uid gives neither rule an I13");
    }

    @Test void aCheckPointRuleThatDoesNotLogGivesNoI13() {
        for (var word : List.of(CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN)) {
            var ledger = cpLedgerWith(CP_KEY_A, 120);
            ledger.coverage.add(new CoverageRow(CP_KEY_A, TODAY, word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
            assertTrue(buildCp(CP, ledger).items().isEmpty(), word.name());
        }
    }

    @Test void theKeyIsTheKeyTheLedgerWriterAndTheCoverageWriterUse() {
        var cpSection = CP.sections().get(0);
        for (var rule : cpSection.rules()) {
            String written = RouLedgerRuleKeys.key(CP, cpSection, rule).orElseThrow().key();
            assertEquals(written, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(CP, cpSection, rule).orElseThrow());
            assertEquals(written, RouRuleKeys.of(CP, cpSection, rule).orElseThrow(), "usage rows and coverage rows share one key");
        }
        assertEquals(CP_KEY_A, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(CP, cpSection, cpSection.rules().get(0)).orElseThrow());
        var panSection = SNAPSHOT.sections().get(0);
        for (var rule : panSection.rules()) {
            String written = RouLedgerRuleKeys.key(SNAPSHOT, panSection, rule).orElseThrow().key();
            assertEquals(written, PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(SNAPSHOT, panSection, rule).orElseThrow());
            assertEquals(written, RouRuleKeys.of(SNAPSHOT, panSection, rule).orElseThrow());
        }
        // A Palo Alto rule without a uuid has a name-fallback key in the writer, flagged identityFallback: not used for I13.
        var named = panSection.rules().get(0);
        var uuidless = new PolicySnapshot.Rule("r9", null, 9, "OBJ-RULE-r9", true, named.source(), named.destination(), named.service(), named.application(),
            "allow", "start=no, end=yes", "", Map.of());
        assertTrue(RouLedgerRuleKeys.key(SNAPSHOT, panSection, uuidless).orElseThrow().identityFallback());
        assertTrue(PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS.keyOf(SNAPSHOT, panSection, uuidless).isEmpty());
    }

    @Test void aCheckPointPackageAnswersI13InTheInsightsListAndDetailWithTheProductionKeys() {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        query.useLedger(repositoryOf(cpLedgerWith(CP_KEY_A, 90)), Clock.fixed(at(TODAY), ZoneOffset.UTC));
        var all = json(query.insights(CP, 0, "", "", 90).body());
        assertEquals(1, all.path("byType").path("I13").asInt());
        for (JsonNode n : all.path("notEvaluable")) assertNotEquals("I13", n.path("insightType").asText(), "I13 is evaluated for this package");
        var rows = json(query.insights(CP, 0, "I13", "", 90).body());
        assertEquals(1, rows.path("total").asInt());
        var row = rows.path("insights").get(0);
        assertEquals("I13", row.path("insightType").asText());
        assertEquals("SUPPORTED", row.path("evidenceGrade").asText());
        assertEquals("c1", row.path("rules").get(0).path("ruleId").asText());
        assertEquals(90, row.path("counter").path("notSeenCoveredDays").asInt());
        var detail = json(query.insightDetail(CP, row.path("insightId").asText(), 90).orElseThrow().body());
        assertEquals("I13", detail.path("insight").path("insightType").asText());

        // The AIView projection of that answer carries masked names only.
        var masked = json(PolicyPrivacy.mask(mapper.convertValue(rows, Map.class), "", names, ips));
        var maskedRow = masked.path("insights").get(0);
        assertEquals("I13", maskedRow.path("insightType").asText());
        assertEquals(90, maskedRow.path("counter").path("notSeenCoveredDays").asInt());
        assertFalse(masked.toString().contains("OBJ-RULE-"));
        assertFalse(masked.toString().contains("uid-a"), "the rule uid never reaches the projection");

        // A Check Point rule without a uid is named as not evaluated on the endpoint.
        var keyless = cpSnapshot(cpRuleWithUid("c1", null));
        var body = json(query.insights(keyless, 0, "", "", 90).body());
        boolean named = false;
        for (JsonNode n : body.path("notEvaluable")) if ("I13".equals(n.path("insightType").asText())) {
            named = true;
            assertEquals(PolicyInsightsUnusedMemberFacts.RULE_KEY_MISSING, n.path("evidence").get(0).asText());
        }
        assertTrue(named, "a keyless Check Point rule is never read as 'no I13'");
    }
}
