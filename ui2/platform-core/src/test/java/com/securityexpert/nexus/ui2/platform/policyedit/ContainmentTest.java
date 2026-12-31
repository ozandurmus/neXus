package com.securityexpert.nexus.ui2.platform.policyedit;

import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.Part.DESTINATION;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.Part.OTHER;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.Part.SERVICE;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.Part.SOURCE;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.State.CANNOT_TELL;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.State.INSIDE;
import static com.securityexpert.nexus.ui2.platform.policyedit.Containment.State.WIDER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/** PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2: no new rule is wider than the old one. */
class ContainmentTest {

    private static final ResolvedObject ANY = ResolvedObject.ANY, UNKNOWN = ResolvedObject.UNKNOWN;
    private static final ResolvedObject USERS = ResolvedObject.network("198.51.100.0/24");
    private static final ResolvedObject SERVERS = ResolvedObject.range("192.0.2.10", "192.0.2.20");
    private static final ResolvedObject LOW = ResolvedObject.tcp("1-1024");
    private static final ResolvedObject CLIENT = ResolvedObject.host("198.51.100.10");
    private static final ResolvedObject SERVER = ResolvedObject.host("192.0.2.10");
    private static final ResolvedObject HTTPS = ResolvedObject.tcp("443");
    private static final List<String> TRACK = List.of("type=Log");
    private static final Containment.Conditions NONE = conditions(List.of(), List.of(), List.of(), List.of(), "Accept", TRACK);

    private static Containment.Conditions conditions(List<String> vpn, List<String> content, List<String> time,
            List<String> installOn, String action, List<String> track) {
        return new Containment.Conditions(vpn, content, time, installOn, action, track);
    }

    private static Containment.Cell of(ResolvedObject... objects) {
        return Containment.Cell.of(Arrays.asList(objects));
    }

    private static Containment.Cell negated(ResolvedObject object) {
        return new Containment.Cell(false, true, List.of(object));
    }

    private static ResolvedObject group(ResolvedObject... members) {
        return new ResolvedObject.Group(Arrays.asList(members));
    }

    private static Containment.Rule rule(Containment.Cell source, Containment.Cell destination, Containment.Cell service) {
        return new Containment.Rule(source, destination, service, NONE);
    }

    private static final Containment OLD = Containment.within(rule(of(USERS), of(SERVERS), of(LOW)));

    private static Containment.Rule planned(Containment.Part part, Containment.Cell cell) {
        return rule(part == SOURCE ? cell : of(CLIENT), part == DESTINATION ? cell : of(SERVER),
                part == SERVICE ? cell : of(HTTPS));
    }

    private static void assertVerdict(Containment.State state, Containment.Part part, Containment.Verdict verdict) {
        assertEquals(state, verdict.state(), verdict.reason());
        assertEquals(part, verdict.part(), verdict.reason());
    }

    @Test
    void everyValueInsideIsInside() {
        var verdict = OLD.prove(rule(of(CLIENT, ResolvedObject.range("198.51.100.20", "198.51.100.30")),
                of(group(SERVER, ResolvedObject.host("192.0.2.20"))),
                of(HTTPS, ResolvedObject.tcp("1-1024"))));

        assertEquals(INSIDE, verdict.state());
        assertNull(verdict.part());
        assertEquals("Every part of the new rule is inside the old rule.", verdict.reason());
    }

    @Test
    void anythingOutsideIsWiderAndNamesTheCell() {
        var cases = new Object[][] {
                {SOURCE, of(CLIENT, ResolvedObject.host("203.0.113.1"))},
                {SOURCE, of(ResolvedObject.network("198.51.0.0/16"))},
                {SOURCE, of(ANY)},
                {DESTINATION, of(ResolvedObject.range("192.0.2.10", "192.0.2.21"))},
                {DESTINATION, of(group(SERVER, USERS))},
                {SERVICE, of(ResolvedObject.tcp("8443"))},
                {SERVICE, of(ResolvedObject.udp("443"))},
                {SERVICE, of(ANY)},
                // A part that certainly lies outside is enough, whatever else cannot be read.
                {SOURCE, of(ResolvedObject.host("203.0.113.1"), UNKNOWN)},
        };
        for (Object[] each : cases) {
            var part = (Containment.Part) each[0];
            assertVerdict(WIDER, part, OLD.prove(planned(part, (Containment.Cell) each[1])));
        }
    }

    @Test
    void anythingThatCannotBeReadIsNeverInside() {
        for (var part : List.of(SOURCE, DESTINATION, SERVICE)) {
            var good = part == SOURCE ? CLIENT : part == DESTINATION ? SERVER : HTTPS;
            var wrongKind = part == SERVICE ? CLIENT : HTTPS;
            for (var cell : List.of(of(good, UNKNOWN), of(group(good, UNKNOWN)), of(group()), of(wrongKind), of(),
                    negated(good))) {
                assertVerdict(CANNOT_TELL, part, OLD.prove(planned(part, cell)));
            }
        }
    }

    @Test
    void anOldCellThatCannotBeReadWholeProvesNothingEvenForAValueItNames() {
        for (var old : List.of(of(group(USERS, UNKNOWN)), of(USERS, UNKNOWN), of(group()), negated(ANY))) {
            var within = Containment.within(rule(old, of(SERVERS), of(LOW)));
            assertVerdict(CANNOT_TELL, SOURCE, within.prove(planned(SOURCE, of(CLIENT))));
            assertVerdict(CANNOT_TELL, SOURCE, within.prove(planned(SOURCE, of(ResolvedObject.host("203.0.113.1")))));
            assertVerdict(CANNOT_TELL, SOURCE, within.prove(planned(SOURCE, of(ANY))));
            assertEquals(INSIDE, within.prove(planned(SOURCE, Containment.Cell.unchanged())).state(), "taken over unchanged");
        }
    }

    private static Containment.Verdict againstExcluded(Containment.Part part, List<ResolvedObject> excluded,
            Containment.Cell planned) {
        var not = new Containment.Cell(false, true, excluded);
        return Containment.within(rule(part == SOURCE ? not : of(USERS), part == DESTINATION ? not : of(SERVERS), of(LOW)))
                .prove(planned(part, planned));
    }

    @Test
    void anOldNegatedAddressCellHoldsWhatItDoesNotName() {
        var outside = ResolvedObject.host("203.0.113.1");
        for (var part : List.of(SOURCE, DESTINATION)) {
            var excluded = List.of(USERS, group(SERVERS));
            for (var inside : List.of(of(outside), of(outside, ResolvedObject.range("192.0.2.21", "192.0.2.30")),
                    of(group(ResolvedObject.network("198.51.101.0/24"))), Containment.Cell.unchanged())) {
                assertEquals(INSIDE, againstExcluded(part, excluded, inside).state());
            }
            // One excluded address is enough, also inside a wider network and beside a value that cannot be read.
            for (var wider : List.of(of(CLIENT), of(outside, SERVER), of(ResolvedObject.network("198.51.0.0/16")), of(ANY),
                    of(CLIENT, UNKNOWN))) {
                assertVerdict(WIDER, part, againstExcluded(part, excluded, wider));
            }
            for (var open : List.of(of(outside, UNKNOWN), of(), of(HTTPS), negated(USERS))) {
                assertVerdict(CANNOT_TELL, part, againstExcluded(part, excluded, open));
            }
            // What the excluded list holds beyond the known part could be the new address.
            assertVerdict(CANNOT_TELL, part, againstExcluded(part, List.of(USERS, UNKNOWN), of(outside)));
            assertVerdict(WIDER, part, againstExcluded(part, List.of(USERS, UNKNOWN), of(CLIENT)));
            assertVerdict(CANNOT_TELL, part, againstExcluded(part, List.of(UNKNOWN), of(ANY)));
        }
    }

    @Test
    void anOldNegatedServiceProvesNothing() {
        var within = Containment.within(rule(of(USERS), of(SERVERS), negated(LOW)));

        assertVerdict(CANNOT_TELL, SERVICE, within.prove(planned(SERVICE, of(ResolvedObject.tcp("8443")))));
        assertVerdict(CANNOT_TELL, SERVICE, within.prove(planned(SERVICE, of(HTTPS))));
    }

    @Test
    void anyContainsEverything() {
        var within = Containment.within(rule(of(group(ANY)), of(ANY), of(ANY)));

        for (var cell : List.of(of(ANY), of(UNKNOWN), of(CLIENT))) {
            assertEquals(INSIDE, within.prove(rule(cell, of(SERVER), of(HTTPS))).state());
        }
        // Every IPv4 address is not Any.
        var allIpv4 = Containment.within(rule(of(ResolvedObject.range("0.0.0.0", "255.255.255.255")), of(SERVERS), of(LOW)));
        assertVerdict(WIDER, SOURCE, allIpv4.prove(planned(SOURCE, of(ANY))));
    }

    @Test
    void aValueThatCannotBeReadIsUnknown() {
        for (var value : List.of(ResolvedObject.host("192.0.2"), ResolvedObject.host(null),
                ResolvedObject.network("192.0.2.1"), ResolvedObject.network("192.0.2.0/33"),
                ResolvedObject.range("192.0.2.9", "192.0.2.1"), ResolvedObject.tcp(">1023"), ResolvedObject.tcp("80, 443"),
                ResolvedObject.tcp("65536"), ResolvedObject.udp("9-1"), ResolvedObject.udp(null))) {
            assertEquals(UNKNOWN, value);
        }
    }

    private static Containment.Verdict fields(Containment.Conditions old, Containment.Conditions planned) {
        var cells = rule(of(USERS), of(SERVERS), of(LOW));
        return Containment.within(new Containment.Rule(cells.source(), cells.destination(), cells.service(), old))
                .prove(new Containment.Rule(cells.source(), cells.destination(), cells.service(), planned));
    }

    @Test
    void theOtherFieldsAreTheOldRulesOwnOrNarrower() {
        var restricted = conditions(List.of("vpn-a", "vpn-b"), List.of("data"), List.of("hours"), List.of("gw-a", "gw-b"),
                "Accept", TRACK);
        var narrower = conditions(List.of("vpn-a"), List.of("data"), List.of("hours"), List.of("gw-b"), "Drop", TRACK);

        assertEquals(INSIDE, fields(restricted, restricted).state());
        assertEquals(INSIDE, fields(restricted, narrower).state());
        assertEquals(INSIDE, fields(NONE, restricted).state());
    }

    @Test
    void anotherFieldThatIsWiderOrNotComparableIsNamed() {
        var cases = new Object[][] {
                {WIDER, "VPN condition", conditions(List.of("vpn-a"), List.of(), List.of(), List.of(), "Accept", TRACK), NONE},
                {WIDER, "content condition", conditions(List.of(), List.of("data"), List.of(), List.of(), "Accept", TRACK), NONE},
                {WIDER, "time condition", conditions(List.of(), List.of(), List.of("hours"), List.of(), "Accept", TRACK), NONE},
                {WIDER, "install-on", conditions(List.of(), List.of(), List.of(), List.of("gw-a"), "Accept", TRACK), NONE},
                {WIDER, "action", conditions(List.of(), List.of(), List.of(), List.of(), "Drop", TRACK), NONE},
                {CANNOT_TELL, "time condition", conditions(List.of(), List.of(), List.of("hours"), List.of(), "Accept", TRACK),
                        conditions(List.of(), List.of(), List.of("nights"), List.of(), "Accept", TRACK)},
                {CANNOT_TELL, "VPN condition", conditions(null, List.of(), List.of(), List.of(), "Accept", TRACK), NONE},
                {CANNOT_TELL, "action", NONE, conditions(List.of(), List.of(), List.of(), List.of(), "Ask", TRACK)},
                {CANNOT_TELL, "track", NONE,
                        conditions(List.of(), List.of(), List.of(), List.of(), "Accept", List.of("type=None"))},
        };
        for (Object[] each : cases) {
            var verdict = fields((Containment.Conditions) each[2], (Containment.Conditions) each[3]);
            assertVerdict((Containment.State) each[0], OTHER, verdict);
            assertEquals(true, verdict.reason().contains((String) each[1]), verdict.reason());
        }
    }

    @Test
    void twoRulesOverlapOnlyWhenAllThreeCellsCertainlyMeet() {
        var one = rule(of(USERS), of(SERVERS), of(LOW));
        var other = ResolvedObject.host("203.0.113.1");
        var cases = new Object[][] {
                {Containment.Overlap.SOME, rule(of(CLIENT), of(SERVER), of(HTTPS))},
                {Containment.Overlap.SOME, rule(of(ANY), of(ANY), of(ANY))},
                {Containment.Overlap.SOME, rule(of(group(other, CLIENT)), of(SERVER, UNKNOWN), of(HTTPS))},
                {Containment.Overlap.NONE, rule(of(other), of(SERVER), of(HTTPS))},
                {Containment.Overlap.NONE, rule(of(UNKNOWN), of(other), of(HTTPS))},
                {Containment.Overlap.NONE, rule(of(CLIENT), of(SERVER), of(ResolvedObject.tcp("8443")))},
                {Containment.Overlap.NONE, rule(of(CLIENT), of(SERVER), of(ResolvedObject.udp("443")))},
                {Containment.Overlap.CANNOT_TELL, rule(of(UNKNOWN), of(SERVER), of(HTTPS))},
                {Containment.Overlap.CANNOT_TELL, rule(of(other, UNKNOWN), of(SERVER), of(HTTPS))},
                {Containment.Overlap.SOME, rule(negated(other), of(SERVER), of(HTTPS))},
                {Containment.Overlap.SOME, rule(negated(CLIENT), of(SERVER), of(HTTPS))},
                {Containment.Overlap.NONE, rule(negated(USERS), of(SERVER), of(HTTPS))},
                {Containment.Overlap.CANNOT_TELL, rule(negated(UNKNOWN), of(SERVER), of(HTTPS))},
                {Containment.Overlap.CANNOT_TELL, rule(negated(ANY), of(SERVER), of(HTTPS))},
        };
        for (int i = 0; i < cases.length; i++) {
            var rule = (Containment.Rule) cases[i][1];
            assertEquals(cases[i][0], Containment.overlap(one, rule), "case " + i);
            assertEquals(cases[i][0], Containment.overlap(rule, one), "case " + i + " the other way round");
        }
        var excluded = rule(negated(CLIENT), of(SERVER), of(HTTPS));
        assertEquals(Containment.Overlap.CANNOT_TELL, Containment.overlap(excluded, excluded));
    }

    @Test
    void widerComesBeforeCannotTell() {
        var verdict = OLD.prove(rule(of(UNKNOWN), of(ResolvedObject.host("203.0.113.1")), of(HTTPS)));

        assertVerdict(WIDER, DESTINATION, verdict);
    }

    @Test
    void fourHundredRulesAreProvenInUnderASecond() {
        List<ResolvedObject> many = new ArrayList<>();
        for (int i = 0; i < 2000; i++) many.add(ResolvedObject.host("198.51." + i / 100 + "." + (i % 100) * 2));
        var old = rule(of(group(many.toArray(ResolvedObject[]::new))), of(SERVERS), of(LOW));
        List<Containment.Rule> rules = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            rules.add(rule(of(many.get(i), many.get(i + 1000)), of(SERVER), of(HTTPS)));
        }

        assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(1)), () -> {
            var within = Containment.within(old);
            for (var each : rules) assertEquals(INSIDE, within.prove(each).state());
        });
    }
}
