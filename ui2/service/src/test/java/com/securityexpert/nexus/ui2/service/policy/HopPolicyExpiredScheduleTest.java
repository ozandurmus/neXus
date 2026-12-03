package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.HopCheckPointEvaluatorTest.*;
import static com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.ZoneOffset;
import java.util.*;

/**
 * Trace hop evaluation leaves out a rule whose every schedule is PROVEN expired (PO decision 2026-12-01 08:25, item 8) and
 * says so with the instant it judged at; every other scheduled rule keeps today's answer. Time-safe: the instant is passed to
 * {@code prepare} and every schedule is built relative to it. Synthetic data only.
 */
class HopPolicyExpiredScheduleTest {
    static final Instant AS_OF = Instant.parse("2026-12-01T12:00:00Z");

    // ---- schedules built relative to AS_OF ---------------------------------------------------------------------------

    /** One-time schedule that ended {@code hours} before {@link #AS_OF}; the stored wall-clock time has no known zone. */
    static PolicySchedule endedHoursBefore(long hours, boolean zoneKnown) {
        String end = AS_OF.minusSeconds(hours * 3600).toString().replace("Z", "").substring(0, 16);
        return new PolicySchedule("one-time", "2026-01-01T00:00", end, List.of(), "UTC", zoneKnown);
    }
    static PolicySchedule recurring() {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(1, 2, 3, 4, 5), List.of(), "08:00", "17:00")), "UTC", false);
    }
    static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    static PolicySnapshot withObjects(PolicySnapshot base, PolicyObject... extra) {
        var objects = new HashMap<>(base.objects());
        for (var object : extra) objects.put(object.id(), object);
        return new PolicySnapshot(base.metadata(), base.sections(), objects, base.failures());
    }

    // ---- Check Point (time object) -----------------------------------------------------------------------------------

    /** A Check Point access rule limited to the given time objects (the stored object ids). */
    static Rule timed(Rule rule, String... timeIds) {
        var extras = new LinkedHashMap<>(rule.extras());
        extras.put("time", List.of(timeIds));
        return new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), rule.enabled(), rule.source(), rule.destination(), rule.service(),
            rule.application(), rule.action(), rule.log(), rule.comment(), extras);
    }
    /** r1 (deny, limited to {@code timeIds}) then r2 (accept): the same two rules in every Check Point case. */
    static PolicySnapshot cp(PolicyObject... times) {
        var ids = Arrays.stream(times).map(PolicyObject::id).toArray(String[]::new);
        var r1 = timed(access("r1", 1, "clients", "web", "https", "Drop", "gw-tango"), ids);
        var r2 = access("r2", 2, "clients", "web", "https", "Accept", "gw-tango");
        return withObjects(snapshot(List.of(r1, r2), null), times);
    }
    static Prepared prepared(PolicySnapshot snapshot) {
        return HopPolicyEvaluator.prepare(snapshot, TANGO, binding(TANGO), DEFAULT_WORK, AS_OF, null);
    }
    static Verdict cpSecurity(PolicySnapshot snapshot) { return prepared(snapshot).security(CLIENT_TO_WEB, null, null); }

    @Test void checkPointExpiredOneTimeRuleIsSkippedListedAndTheNextRuleDecides() {
        var verdict = cpSecurity(cp(time(obj("t1"), endedHoursBefore(48, false))));
        assertEquals(ALLOWED, verdict.verdict());
        assertEquals("r2", verdict.decidingRule().get("ruleId"));
        assertEquals(List.of(), verdict.undecidableRules());
        var skip = verdict.expiredSkip();
        assertEquals(AS_OF.toString(), skip.asOf());
        assertEquals(1, skip.total());
        assertEquals(1, skip.rules().size());
        assertEquals("r1", skip.rules().get(0).get("ruleId")); assertEquals(1, skip.rules().get(0).get("number"));
        assertEquals("RULE-r1", skip.rules().get(0).get("name"));
        assertEquals(Set.of("ruleId", "number", "name"), skip.rules().get(0).keySet());
    }
    @Test void withoutTheProofTheSameRuleStillMakesTheHopUnknown() {
        var verdict = cpSecurity(cp(time(obj("t1"), endedHoursBefore(2, false))));
        assertEquals(UNKNOWN, verdict.verdict());
        assertEquals(List.of("r1"), verdict.undecidableRules().stream().map(r -> r.get("ruleId")).toList());
        assertEquals(0, verdict.expiredSkip().total()); assertEquals(List.of(), verdict.expiredSkip().rules());
        assertEquals(AS_OF.toString(), verdict.expiredSkip().asOf(), "the instant is disclosed even when nothing was skipped");
    }
    @Test void anUnknownZoneNeedsTwentySixHoursPastTheEnd() {
        assertEquals(0, cpSecurity(cp(time(obj("t1"), endedHoursBefore(2, false)))).expiredSkip().total());
        assertEquals(0, cpSecurity(cp(time(obj("t1"), endedHoursBefore(25, false)))).expiredSkip().total());
        assertEquals(1, cpSecurity(cp(time(obj("t1"), endedHoursBefore(27, false)))).expiredSkip().total());
        assertEquals(ALLOWED, cpSecurity(cp(time(obj("t1"), endedHoursBefore(27, false)))).verdict());
        // A known zone proves expiry right after the end.
        assertEquals(1, cpSecurity(cp(time(obj("t1"), endedHoursBefore(2, true)))).expiredSkip().total());
    }
    @Test void aRecurringScheduleAnUpcomingOneAndAnUnreadableOneAreNeverSkipped() {
        var upcoming = new PolicySchedule("one-time", "2027-01-01T00:00", "2027-02-01T00:00", List.of(), "UTC", true);
        for (var schedule : List.of(recurring(), upcoming, PolicySchedule.unknown())) {
            var verdict = cpSecurity(cp(time(obj("t1"), schedule)));
            assertEquals(UNKNOWN, verdict.verdict());
            assertEquals(0, verdict.expiredSkip().total());
        }
    }
    @Test void oneLiveScheduleAmongExpiredOnesKeepsTheRule() {
        var verdict = cpSecurity(cp(time(obj("t1"), endedHoursBefore(48, false)), time(obj("t2"), recurring())));
        assertEquals(UNKNOWN, verdict.verdict());
        assertEquals(0, verdict.expiredSkip().total());
        assertEquals(1, cpSecurity(cp(time(obj("t1"), endedHoursBefore(48, false)), time(obj("t3"), endedHoursBefore(90, false)))).expiredSkip().total());
    }
    @Test void aTimeGroupAnUnresolvedAndAMissingReferenceAreNeverSkipped() {
        var group = new PolicyObject(obj("tg"), "OBJ-TG-01", "time-group", List.of(obj("t1")), List.of(), "RESOLVED");
        var unresolved = new PolicyObject(obj("tu"), "OBJ-TIME-tu", "time", List.of(), List.of(), "UNRESOLVED");
        var stub = new PolicyObject(obj("ts"), "OBJ-TIME-ts", "time", List.of(), List.of(), "RESOLVED");
        for (var broken : List.of(group, unresolved, stub)) {
            var verdict = cpSecurity(cp(time(obj("t1"), endedHoursBefore(48, false)), broken));
            assertEquals(UNKNOWN, verdict.verdict(), broken.id());
            assertEquals(0, verdict.expiredSkip().total(), broken.id());
        }
        var dangling = timed(access("r1", 1, "clients", "web", "https", "Drop", "gw-tango"), obj("nowhere"));
        var missing = cpSecurity(withObjects(snapshot(List.of(dangling, access("r2", 2, "clients", "web", "https", "Accept", "gw-tango")), null),
            time(obj("t1"), endedHoursBefore(48, false))));
        assertEquals(UNKNOWN, missing.verdict()); assertEquals(0, missing.expiredSkip().total());
    }
    @Test void aSkippedRuleNeverTurnsAnUnknownHopIntoADecisionByItself() {
        // Only the expired rule would decide; with nothing after it the hop stays UNKNOWN (no cleanup rule is collected).
        var only = timed(access("r1", 1, "clients", "web", "https", "Drop", "gw-tango"), obj("t1"));
        var snapshot = withObjects(snapshot(List.of(only), null), time(obj("t1"), endedHoursBefore(48, false)));
        var verdict = cpSecurity(snapshot);
        assertEquals(UNKNOWN, verdict.verdict());
        assertNull(verdict.decidingRule());
        assertEquals(1, verdict.expiredSkip().total());
    }
    @Test void theVerdictOverTheRemainingRulesIsExactlyTheVerdictWithoutTheSkippedRule() {
        var expired = cpSecurity(cp(time(obj("t1"), endedHoursBefore(48, false))));
        var r2 = access("r2", 2, "clients", "web", "https", "Accept", "gw-tango");
        var without = cpSecurity(snapshot(List.of(r2), null));
        assertEquals(without.verdict(), expired.verdict()); assertEquals(without.reason(), expired.reason());
        assertEquals(without.decidingRule(), expired.decidingRule());
        assertEquals(without.undecidableRules(), expired.undecidableRules());
    }
    @Test void aDisabledRuleIsNotListedAsExpired() {
        var disabled = timed(access("r1", 1, "clients", "web", "https", "Drop", "gw-tango"), obj("t1"));
        disabled = new Rule(disabled.id(), disabled.uuid(), disabled.number(), disabled.name(), false, disabled.source(), disabled.destination(),
            disabled.service(), disabled.application(), disabled.action(), disabled.log(), disabled.comment(), disabled.extras());
        var snapshot = withObjects(snapshot(List.of(disabled, access("r2", 2, "clients", "web", "https", "Accept", "gw-tango")), null),
            time(obj("t1"), endedHoursBefore(48, false)));
        var verdict = cpSecurity(snapshot);
        assertEquals(ALLOWED, verdict.verdict()); assertEquals(0, verdict.expiredSkip().total());
    }
    @Test void skippedRowsAreCappedAtFiftyButTheTotalIsComplete() {
        var rules = new ArrayList<Rule>();
        for (int i = 0; i < 60; i++) rules.add(timed(access("x" + i, i + 1, "clients", "web", "https", "Drop", "gw-tango"), obj("t1")));
        rules.add(access("r2", 61, "clients", "web", "https", "Accept", "gw-tango"));
        var verdict = cpSecurity(withObjects(snapshot(rules, null), time(obj("t1"), endedHoursBefore(48, false))));
        assertEquals(ALLOWED, verdict.verdict());
        assertEquals(60, verdict.expiredSkip().total()); assertEquals(EXPIRED_LISTED, verdict.expiredSkip().rules().size()); assertEquals(50, EXPIRED_LISTED);
    }
    @Test void theHopCarriesTheDisclosureAndTheJoinedObjectMapDecidesWhenGiven() {
        var stubbed = cp(new PolicyObject(obj("t1"), "OBJ-TIME-t1", "time", List.of(), List.of(), "RESOLVED"));
        assertEquals(UNKNOWN, cpSecurity(stubbed).verdict());
        var joined = new HashMap<>(stubbed.objects()); joined.put(obj("t1"), time(obj("t1"), endedHoursBefore(48, false)));
        var hop = HopPolicyEvaluator.prepare(stubbed, TANGO, binding(TANGO), DEFAULT_WORK, AS_OF, joined).checkPoint(CLIENT_TO_WEB);
        assertEquals(ALLOWED, hop.preNatAccess().verdict(), "the access evaluation (the hop's NAT is not part of this proof)");
        assertEquals(1, hop.skippedExpired().total()); assertEquals(AS_OF.toString(), hop.skippedExpired().asOf());
    }
    @Test void theInstantIsTheCallersNotTheClock() {
        var snapshot = cp(time(obj("t1"), endedHoursBefore(48, false)));
        // Judged a week earlier the same schedule is not yet expired: nothing in the evaluator reads the current time.
        var earlier = HopPolicyEvaluator.prepare(snapshot, TANGO, binding(TANGO), DEFAULT_WORK, AS_OF.minusSeconds(7 * 86400), null)
            .security(CLIENT_TO_WEB, null, null);
        assertEquals(UNKNOWN, earlier.verdict());
        assertEquals(AS_OF.minusSeconds(7 * 86400).toString(), earlier.expiredSkip().asOf());
        assertEquals(AS_OF, prepared(snapshot).asOf());
    }

    // ---- Palo Alto (schedule object), through the real mapper ---------------------------------------------------------

    static final String SERIAL = "SYNTHETIC-SERIAL-0004";
    static final Device PAN_DEVICE = new Device("device-tango", "vsys1", SERIAL);
    static final DateTimeFormatter PAN_TIME = DateTimeFormatter.ofPattern("uuuu/MM/dd@HH:mm").withZone(ZoneOffset.UTC);

    /** A one-time Panorama schedule whose only window ended {@code hours} before {@link #AS_OF} (the stored time has no zone). */
    static String panSchedule(String name, long hours) {
        Instant end = AS_OF.minusSeconds(hours * 3600);
        return "<entry name='" + name + "'><schedule-type><non-recurring><member>" + PAN_TIME.format(end.minusSeconds(3600)) + "-" + PAN_TIME.format(end)
            + "</member></non-recurring></schedule-type></entry>";
    }
    static String panRule(String name, String action, String schedule) {
        return "<entry name='" + name + "' uuid='uuid-" + name + "'><from><member>any</member></from><to><member>any</member></to>"
            + "<source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service>"
            + "<application><member>any</member></application>" + (schedule == null ? "" : "<schedule>" + schedule + "</schedule>")
            + "<action>" + action + "</action></entry>";
    }
    static PolicySnapshot pan(String schedules, String... rules) {
        String xml = "<config><shared><schedule>" + schedules + "</schedule></shared><devices><entry name='localhost.localdomain'><device-group>"
            + "<entry name='DG-TANGO'><pre-rulebase><security><rules>" + String.join("", rules) + "</rules></security><nat><rules></rules></nat></pre-rulebase>"
            + "<post-rulebase><security><rules></rules></security><nat><rules></rules></nat></post-rulebase></entry></device-group></entry></devices></config>";
        var metadata = new Metadata("pan-policy-01", "panorama-1", "MGR-BRAVO-01", "PAN", "dg-1", "DG-TANGO", "DG-TANGO",
            "2026-11-04T08:00:00Z", "", List.of(new Target("device-tango", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        return new PanoramaPolicyMapper().map(metadata, xml, "DG-TANGO", Map.of(), false);
    }
    static Verdict panSecurity(PolicySnapshot snapshot) {
        var tuple = new Tuple("198.51.100.20", "203.0.113.10", "tcp", 443);
        return HopPolicyEvaluator.prepare(snapshot, PAN_DEVICE, Binding.NONE, DEFAULT_WORK, AS_OF, null).security(tuple, "ZONE-UNTRUST", "ZONE-DMZ");
    }

    @Test void paloAltoExpiredScheduleObjectIsSkippedAndTheNextRuleDecides() {
        var verdict = panSecurity(pan(panSchedule("SCH-ONCE-01", 72), panRule("RULE-DENY-01", "deny", "SCH-ONCE-01"), panRule("RULE-ALLOW-01", "allow", null)));
        assertEquals(ALLOWED, verdict.verdict());
        assertEquals("RULE-ALLOW-01", verdict.decidingRule().get("name"));
        assertEquals(1, verdict.expiredSkip().total());
        assertEquals("RULE-DENY-01", verdict.expiredSkip().rules().get(0).get("name"));
        assertEquals(AS_OF.toString(), verdict.expiredSkip().asOf());
    }
    @Test void paloAltoScheduleWithinTheMarginAndARecurringOneAreNotSkipped() {
        var within = panSecurity(pan(panSchedule("SCH-ONCE-01", 3), panRule("RULE-DENY-01", "deny", "SCH-ONCE-01"), panRule("RULE-ALLOW-01", "allow", null)));
        assertEquals(UNKNOWN, within.verdict()); assertEquals(0, within.expiredSkip().total());
        String weekly = "<entry name='SCH-WEEK-01'><schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type></entry>";
        var recurring = panSecurity(pan(weekly, panRule("RULE-DENY-01", "deny", "SCH-WEEK-01"), panRule("RULE-ALLOW-01", "allow", null)));
        assertEquals(UNKNOWN, recurring.verdict()); assertEquals(0, recurring.expiredSkip().total());
    }
    @Test void paloAltoUnresolvedScheduleReferenceIsNotSkipped() {
        var verdict = panSecurity(pan(panSchedule("SCH-ONCE-01", 72), panRule("RULE-DENY-01", "deny", "SCH-MISSING-01"), panRule("RULE-ALLOW-01", "allow", null)));
        assertEquals(UNKNOWN, verdict.verdict()); assertEquals(0, verdict.expiredSkip().total());
    }

    // ---- Cisco ASA and FortiGate: the schedule is not resolved to a stored schedule object, so nothing is skipped -------

    @Test void ciscoAsaHopKeepsItsAnswerAndSaysAsOf() {
        var snapshot = AsaPolicyMapper.map("dev-asa-1", "Cisco ASA dev-asa-1", "2026-11-14T02:00:00Z", "artefact", AsaConfigPolicyParser.parse("""
            ASA Version 9.18(4)22
            interface GigabitEthernet0/0
             nameif outside
             security-level 0
            interface GigabitEthernet0/1
             nameif inside
             security-level 100
            access-list ACL-IN extended permit tcp any host 203.0.113.10 eq https
            access-group ACL-IN in interface inside
            """));
        var hop = HopPolicyEvaluator.prepare(snapshot, new Device("dev-asa-1", "", null), Binding.NONE, DEFAULT_WORK, AS_OF, null)
            .asa(new Tuple("198.51.100.20", "203.0.113.10", "tcp", 443), "inside", "outside");
        assertEquals(ALLOWED, hop.verdict());
        assertEquals(0, hop.skippedExpired().total()); assertEquals(AS_OF.toString(), hop.skippedExpired().asOf());
    }
    @Test void fortiGatePolicyWithANamedScheduleStaysUnresolvedAndIsNotSkipped() {
        String config = "#config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=0:user=admin\n"
            + "config system interface\n edit \"port1\"\n set vdom \"root\"\n set ip 192.0.2.1 255.255.255.0\n next\n edit \"port2\"\n set vdom \"root\"\n set ip 198.51.100.1 255.255.255.0\n next\nend\n"
            + "config firewall address\n edit \"all\"\n next\nend\n"
            + "config firewall service custom\n edit \"HTTPS\"\n set tcp-portrange 443\n next\nend\n"
            + "config firewall policy\n edit 1\n set srcintf \"port1\"\n set dstintf \"port2\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set action deny\n set schedule \"SCH-ONCE-01\"\n set service \"HTTPS\"\n next\n"
            + " edit 2\n set srcintf \"port1\"\n set dstintf \"port2\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set action accept\n set schedule \"always\"\n set service \"HTTPS\"\n next\nend\n";
        var snapshot = FortiGatePolicyMapper.map("dev-fgt-1", "FortiGate dev-fgt-1", "2026-11-14T02:00:00Z", "artefact", FortiGateConfigPolicyParser.parse(config)).get(0);
        var hop = HopPolicyEvaluator.prepare(snapshot, new Device("dev-fgt-1", "root", null), Binding.NONE, DEFAULT_WORK, AS_OF, null)
            .fortiGate(new Tuple("192.0.2.5", "198.51.100.20", "tcp", 443), "port1", "port2");
        assertEquals(UNKNOWN, hop.verdict());
        assertEquals(0, hop.skippedExpired().total());
    }
}
