package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Cell;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.SourceAnswer;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

class SourceReachEvaluatorTest {

    private static final String SOURCE = "192.0.2.10";

    /** A synthetic policy; object ids are their names. */
    private static final class Fixture {
        final String vendor;
        final String name;
        final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        final List<PolicySnapshot.Section> sections = new ArrayList<>();
        final List<PolicySnapshot.Rule> rules = new ArrayList<>();
        final List<PolicySnapshot.CollectionFailure> failures = new ArrayList<>();

        Fixture(String vendor, String name) {
            this.vendor = vendor;
            this.name = name;
            object("any", "any", List.of(), List.of(), "RESOLVED");
        }

        Fixture object(String id, String type, List<String> members, List<String> values, String status) {
            objects.put(id, new PolicySnapshot.PolicyObject(id, id, type, members, values, status));
            return this;
        }

        String host(String id, String address) {
            object(id, "address", List.of(), List.of("ipv4-address: " + address), "RESOLVED");
            return id;
        }

        String net(String id, String network, int length) {
            object(id, "address", List.of(), List.of("subnet4: " + network, "mask-length4: " + length), "RESOLVED");
            return id;
        }

        String tcp(String ports) {
            object("tcp-" + ports, "service", List.of(), List.of("protocol: tcp", "port: " + ports), "RESOLVED");
            return "tcp-" + ports;
        }

        String icmp() {
            object("echo", "service", List.of(), List.of("protocol: icmp", "icmp-type: 8"), "RESOLVED");
            return "echo";
        }

        Fixture rule(String ruleName, String action, String source, String destination, String... services) {
            return rule(ruleName, action, cell(source), cell(destination), cell(services), Map.of(), true);
        }

        Fixture rule(String ruleName, String action, PolicySnapshot.Cell source, PolicySnapshot.Cell destination,
                PolicySnapshot.Cell service, Map<String, List<String>> more, boolean enabled) {
            Map<String, List<String>> extras = new LinkedHashMap<>();
            if (vendor.equals("CP")) {
                extras.put("install-on", List.of("any"));
                extras.put("time", List.of("any"));
                extras.put("layer-name", List.of("Network"));
            } else {
                extras.put("from", List.of("any"));
                extras.put("to", List.of("any"));
            }
            extras.putAll(more);
            PolicySnapshot.Cell application = vendor.equals("PAN") ? cell("any") : new PolicySnapshot.Cell(List.of(), false);
            rules.add(new PolicySnapshot.Rule(name + "/" + ruleName, ruleName, rules.size() + 1, ruleName, enabled, source,
                    destination, service, application, action, "", "", extras));
            return this;
        }

        /** Closes the rules so far into one section. */
        Fixture section(String source, String parentRuleId) {
            sections.add(new PolicySnapshot.Section(name + "-" + sections.size(), "Section " + sections.size(), source,
                    parentRuleId, rules));
            rules.clear();
            return this;
        }

        PolicySnapshot snapshot() {
            if (!rules.isEmpty()) section(vendor.equals("CP") ? "CP access layer" : "shared", null);
            return new PolicySnapshot(new PolicySnapshot.Metadata(name, "source", "source", vendor, "container", "container",
                    name, "2026-12-24T00:00:00Z", "", List.of()), sections, objects, failures);
        }

        SourceReachInput.Policy policy() {
            return new SourceReachInput.Policy(snapshot());
        }
    }

    private static PolicySnapshot.Cell cell(String... refs) {
        return new PolicySnapshot.Cell(List.of(refs), false);
    }

    private static PolicySnapshot.Cell not(String... refs) {
        return new PolicySnapshot.Cell(List.of(refs), true);
    }

    private static Fixture cp(String name) {
        return new Fixture("CP", name);
    }

    /** An entry policy permitting the source to one server on the given ports. */
    private static Fixture entry(String... ports) {
        Fixture entry = cp("FW-ALFA-01");
        String[] services = new String[ports.length];
        for (int i = 0; i < ports.length; i++) services[i] = entry.tcp(ports[i]);
        return entry.rule("permit", "Accept", entry.host("client", SOURCE), entry.host("server", "198.51.100.20"), services);
    }

    private static SourceAnswer answer(Fixture entry, Fixture... others) {
        return SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry.policy(),
                java.util.Arrays.stream(others).map(Fixture::policy).toList())).sources().get(0);
    }

    private static Cell only(Fixture entry, Fixture other) {
        SourceAnswer answer = answer(entry, other);
        assertEquals(1, answer.rows().size());
        return answer.rows().get(0).others().get(0);
    }

    private static List<String> ports(Cell cell, PortVerdict verdict) {
        return cell.ports().stream().filter(p -> p.verdict() == verdict).flatMap(p -> p.ports().stream()).sorted().toList();
    }

    private static PortResult result(Cell cell, String port) {
        return cell.ports().stream().filter(p -> p.ports().contains(port)).findFirst().orElseThrow();
    }

    @Test
    void firstMatchPerPortShadowsLaterRules() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("drop-https", "Drop", "any", "any", other.tcp("443"))
                .rule("allow-web", "Accept", "any", "any", other.tcp("80"), other.tcp("443"));

        Cell cell = only(entry("80", "443"), other);

        assertEquals(CellValue.PARTLY, cell.value());
        assertEquals(SourceReachResult.BASIS, cell.basis());
        assertEquals("allow-web", result(cell, "tcp/80").rule().name());
        assertEquals(PortVerdict.DROPPED, result(cell, "tcp/443").verdict());
        assertEquals("drop-https", result(cell, "tcp/443").rule().name());
    }

    @Test
    void aRangeSplitsAcrossRules() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("low", "Accept", "any", "any", other.tcp("8000-8004"))
                .rule("middle", "Drop", "any", "any", other.tcp("8005"))
                .rule("high", "Accept", "any", "any", other.tcp("8006-8010"));

        Cell cell = only(entry("8000-8012"), other);

        assertEquals(CellValue.PARTLY, cell.value());
        assertEquals(List.of("tcp/8000-8004", "tcp/8006-8010"), ports(cell, PortVerdict.PASSES));
        assertEquals(List.of("tcp/8005", "tcp/8011-8012"), ports(cell, PortVerdict.DROPPED));
        assertNull(result(cell, "tcp/8011-8012").rule());
        assertEquals(SourceReachResult.NO_MATCHING_RULE, result(cell, "tcp/8011-8012").reason());
    }

    @Test
    void denyByDefaultAndDisabledRulesIgnored() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("off", "Accept", cell("any"), cell("any"), cell("any"), Map.of(), false);

        Cell cell = only(entry("443"), other);

        assertEquals(CellValue.BLOCKED, cell.value());
        assertEquals(SourceReachResult.NO_MATCHING_RULE, result(cell, "tcp/443").reason());
    }

    @Test
    void aNegatedDestinationIsExact() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("outside-only", "Accept", cell("any"), not(other.net("servers", "198.51.100.0", 24)), cell("any"),
                Map.of(), true);
        assertEquals(CellValue.BLOCKED, only(entry("443"), other).value());

        Fixture entry = cp("FW-ALFA-01");
        entry.rule("not-there", "Accept", cell(entry.host("client", SOURCE)),
                not(entry.net("kept-out", "128.0.0.0", 1)), cell(entry.tcp("443")), Map.of(), true);
        Row row = answer(entry, other).rows().get(0);
        assertEquals("not kept-out", row.destination());
        assertEquals("0.0.0.0/1", row.addresses());
        assertEquals(CellValue.PASSES, row.others().get(0).value());
    }

    @Test
    void aUserRuleBeforeTheMatchIsUnknown() {
        Fixture other = cp("FW-BRAVO-02");
        other.object("staff", "access-role", List.of(), List.of("networks: any"), "DYNAMIC");
        other.rule("staff-drop", "Drop", "staff", "any", other.tcp("443"))
                .rule("allow", "Accept", "any", "any", "any");

        Cell cell = only(entry("80", "443"), other);

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals(List.of("user or category constraint"), cell.reasons());
        assertEquals("staff-drop", result(cell, "tcp/443").rule().name());
        assertEquals(List.of("tcp/80"), ports(cell, PortVerdict.PASSES));
    }

    @Test
    void aRoleWhoseNetworksDoNotHoldTheSourceDoesNotMatter() {
        Fixture other = cp("FW-BRAVO-02");
        other.object("staff", "access-role", List.of(), List.of("networks: " + other.net("office", "203.0.113.0", 24)), "DYNAMIC");
        other.rule("staff-drop", "Drop", "staff", "any", "any").rule("allow", "Accept", "any", "any", "any");

        assertEquals(CellValue.PASSES, only(entry("443"), other).value());
    }

    @Test
    void anUnresolvedObjectNeverPasses() {
        Fixture other = cp("FW-BRAVO-02");
        other.object("ghost", "unresolved", List.of(), List.of(), "UNRESOLVED");
        other.rule("ghost-rule", "Accept", "any", "ghost", "any");

        Cell cell = only(entry("443"), other);

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals(List.of("unresolved object"), cell.reasons());
    }

    @Test
    void installOnAndScheduleAheadOfTheMatchAreUnknown() {
        Fixture elsewhere = cp("FW-BRAVO-02");
        elsewhere.object("gw", "gateway", List.of(), List.of(), "RESOLVED");
        elsewhere.rule("one-gateway", "Accept", cell("any"), cell("any"), cell("any"),
                Map.of("install-on", List.of("gw")), true);
        assertEquals(List.of("INSTALL_ON_UNPROVEN"), only(entry("443"), elsewhere).reasons());

        Fixture timed = cp("FW-JULIET-06");
        timed.objects.put("window", new PolicySnapshot.PolicyObject("window", "window", "time", List.of(), List.of(),
                "RESOLVED", new PolicySchedule("one-time", null, "2026-01-01T00:00:00Z", List.of(), "UTC", true)));
        timed.rule("old-drop", "Drop", cell("any"), cell("any"), cell("any"), Map.of("time", List.of("window")), true)
                .rule("allow", "Accept", "any", "any", "any");
        assertEquals(List.of("time or content constraint"), only(entry("443"), timed).reasons());

        SourceReachResult judged = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE),
                entry("443").policy(), List.of(timed.policy()), List.of(), Instant.parse("2026-12-24T00:00:00Z"), 1000));
        assertEquals(CellValue.PASSES, judged.sources().get(0).rows().get(0).others().get(0).value());
    }

    @Test
    void anyDestinationIsLeftOutAndCounted() {
        Fixture entry = entry("443");
        entry.rule("to-everything", "Accept", "client", "any", "any");

        SourceAnswer answer = answer(entry);

        assertEquals(2, answer.entryRules());
        assertEquals(1, answer.destinationAnyLeftOut());
        assertEquals(1, answer.rows().size());
    }

    @Test
    void anEarlierEntryRuleCutsTheRuleAndIsNamed() {
        Fixture entry = cp("FW-ALFA-01");
        String client = entry.host("client", SOURCE);
        String server = entry.host("server", "198.51.100.20");
        entry.rule("no-ssh", "Drop", "any", server, entry.tcp("22"))
                .rule("permit", "Accept", client, server, entry.tcp("22"), entry.tcp("443"));

        Row row = answer(entry).rows().get(0);

        assertEquals(CellValue.PARTLY, row.entry().value());
        assertEquals("no-ssh", result(row.entry(), "tcp/22").rule().name());
        assertEquals("permit", result(row.entry(), "tcp/443").rule().name());
    }

    @Test
    void aSlashEightIsComputedOnRanges() {
        Fixture entry = cp("FW-ALFA-01");
        entry.rule("to-estate", "Accept", cell(entry.host("client", SOURCE)), cell(entry.net("estate", "10.0.0.0", 8)),
                cell(entry.tcp("443")), Map.of(), true);
        Fixture other = cp("FW-BRAVO-02");
        other.rule("except", "Drop", "any", other.host("one", "10.1.2.3"), "any")
                .rule("allow", "Accept", "any", other.net("all-of-it", "10.0.0.0", 8), "any");

        Cell cell = answer(entry, other).rows().get(0).others().get(0);

        assertEquals(CellValue.PARTLY, cell.value());
        assertEquals("10.1.2.3", cell.ports().stream().filter(p -> p.verdict() == PortVerdict.DROPPED).findFirst()
                .orElseThrow().addresses());

        Cell limited = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry.policy(),
                List.of(other.policy()), List.of(), null, 1)).sources().get(0).rows().get(0).others().get(0);
        assertEquals(CellValue.UNKNOWN, limited.value());
        assertEquals(List.of("work limit"), limited.reasons());
    }

    @Test
    void checkPointOrderedAndInlineLayersMustAllPass() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("network-allow", "Accept", "any", "any", "any").section("CP access layer", null);
        other.rule("enter", "Apply Layer", "any", "any", "any").section("CP access layer", null);
        PolicySnapshot.Rule enter = other.sections.get(1).rules().get(0);
        // The second ordered layer is named apart and numbered from one again.
        other.sections.set(1, new PolicySnapshot.Section("second", "Second", "CP access layer", null,
                List.of(new PolicySnapshot.Rule(enter.id(), enter.uuid(), 1, enter.name(), true, enter.source(),
                        enter.destination(), enter.service(), enter.application(), enter.action(), "", "",
                        Map.of("install-on", List.of("any"), "time", List.of("any"), "layer-name", List.of("Application"))))));
        other.rule("inline-drop", "Drop", "any", "any", other.tcp("22")).rule("inline-web", "Accept", "any", "any", other.tcp("443"))
                .section("CP access layer", enter.id());

        Cell cell = only(entry("22", "443", "8443"), other);

        assertEquals(CellValue.PARTLY, cell.value());
        assertEquals("inline-web", result(cell, "tcp/443").rule().name());
        assertEquals("inline-drop", result(cell, "tcp/22").rule().name());
        assertEquals(SourceReachResult.NO_MATCHING_RULE, result(cell, "tcp/8443").reason());
    }

    @Test
    void icmpMulticastAndOwnSubnetHaveTheirOwnRowState() {
        Fixture entry = cp("FW-ALFA-01");
        String client = entry.host("client", SOURCE);
        entry.rule("ping", "Accept", client, entry.host("server", "198.51.100.20"), entry.icmp())
                .rule("stream", "Accept", client, entry.host("group", "239.1.1.1"), entry.tcp("443"))
                .rule("neighbour", "Accept", client, entry.host("near", "192.0.2.99"), "tcp-443");

        SourceReachResult result = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE, "not-an-address"),
                entry.policy(), List.of(cp("FW-BRAVO-02").rule("all", "Accept", "any", "any", "any").policy()),
                List.of("192.0.2.0/24"), null, 1000));

        assertEquals(List.of(RowState.ICMP_ONLY, RowState.MULTICAST, RowState.SOURCE_SUBNET),
                result.sources().get(0).rows().stream().map(Row::state).toList());
        assertTrue(result.sources().get(0).rows().stream().allMatch(r -> r.entry() == null && r.others().isEmpty()));
        assertEquals(SourceReachEvaluator.SOURCE_NOT_READABLE, result.sources().get(1).problem());
    }

    @Test
    void paloAltoZonesApplicationsAndTargetsAreNeverGuessed() {
        Fixture zoned = new Fixture("PAN", "FW-ROMEO-03");
        zoned.rule("zoned", "allow", cell("any"), cell("any"), cell("any"),
                Map.of("from", List.of("inside"), "to", List.of("dmz")), true);
        assertEquals(List.of("ZONE_REQUIRED"), only(entry("443"), zoned).reasons());

        Cell known = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry("443").policy(),
                List.of(new SourceReachInput.Policy(zoned.snapshot(), null,
                        Map.of("inside", List.of("192.0.2.0/24"), "dmz", List.of("198.51.100.0/24"))))))
                .sources().get(0).rows().get(0).others().get(0);
        assertEquals(CellValue.PASSES, known.value());

        Fixture application = new Fixture("PAN", "FW-SIERRA-04");
        application.object("ssl", "application", List.of(), List.of("default/port: tcp/443"), "RESOLVED");
        application.rule("by-app", "allow", cell("any"), cell("any"), cell("any"), Map.of(), true);
        PolicySnapshot.Rule rule = application.rules.remove(0);
        application.rules.add(new PolicySnapshot.Rule(rule.id(), rule.uuid(), 1, rule.name(), true, rule.source(),
                rule.destination(), rule.service(), cell("ssl"), rule.action(), "", "", rule.extras()));
        assertEquals(List.of("application constraint"), only(entry("443"), application).reasons());

        Fixture targeted = new Fixture("PAN", "FW-DELTA-05");
        targeted.rule("some-firewalls", "allow", cell("any"), cell("any"), cell("any"),
                Map.of("target-selectors", List.of("opaque")), true);
        assertEquals(List.of("PAN_TARGET_UNPROVEN"), only(entry("443"), targeted).reasons());

        Fixture none = new Fixture("PAN", "FW-ECHO-06");
        none.rule("drop-ssh", "deny", cell("any"), cell("any"), cell(none.tcp("22")), Map.of(), true);
        assertEquals(CellValue.BLOCKED, only(entry("443"), none).value());
    }

    @Test
    void anIncompletePolicyAndAccessListsAreUnknown() {
        Fixture incomplete = cp("FW-BRAVO-02").rule("all", "Accept", "any", "any", "any");
        incomplete.failures.add(new PolicySnapshot.CollectionFailure("layer", "TIMEOUT"));
        assertEquals(List.of("SNAPSHOT_INCOMPLETE"), only(entry("443"), incomplete).reasons());

        Fixture lists = new Fixture("ASA", "FW-KILO-07").rule("all", "permit", "any", "any", "any");
        assertEquals(List.of("ASA_INTERFACE_UNKNOWN"), only(entry("443"), lists).reasons());
    }

    /** The example of the lane report. */
    @Test
    void reportExample() {
        Fixture entry = cp("FW-TANGO-04");
        String client = entry.host("client", SOURCE);
        entry.rule("to-web", "Accept", client, entry.host("web-01", "198.51.100.20"), entry.tcp("80"), entry.tcp("443"))
                .rule("to-db", "Accept", client, entry.net("db-net", "203.0.113.0", 24), entry.tcp("1521"));
        Fixture juliet = cp("FW-JULIET-06");
        juliet.rule("no-http", "Drop", "any", "any", juliet.tcp("80"))
                .rule("web", "Accept", "any", juliet.net("web-net", "198.51.100.0", 24), juliet.tcp("443"));
        Fixture bravo = cp("FW-BRAVO-02");
        bravo.object("staff", "access-role", List.of(), List.of("networks: any"), "DYNAMIC");
        bravo.rule("staff-db", "Accept", "staff", "any", bravo.tcp("1521"))
                .rule("web", "Accept", "any", "any", bravo.tcp("80"), bravo.tcp("443"));

        SourceAnswer answer = answer(entry, juliet, bravo);

        assertEquals(List.of("web-01", "db-net"), answer.rows().stream().map(Row::destination).toList());
        assertEquals(List.of(CellValue.PASSES, CellValue.PASSES),
                answer.rows().stream().map(r -> r.entry().value()).toList());
        assertEquals(List.of(CellValue.PARTLY, CellValue.BLOCKED),
                answer.rows().stream().map(r -> r.others().get(0).value()).toList());
        assertEquals(List.of(CellValue.PASSES, CellValue.UNKNOWN),
                answer.rows().stream().map(r -> r.others().get(1).value()).toList());
    }
}
