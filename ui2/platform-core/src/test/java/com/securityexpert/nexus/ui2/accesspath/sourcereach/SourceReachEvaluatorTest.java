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

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;

import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Cell;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.SourceAnswer;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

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

        /** Check Point layer name to its read end action; a layer not named here ends with {@code end} (null: not read). */
        final Map<String, String> endByName = new LinkedHashMap<>();
        String end = "drop";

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
            Map<String, List<String>> layers = new LinkedHashMap<>();
            for (PolicySnapshot.Section s : sections) {
                if (!s.source().equals("CP access layer") || s.rules().isEmpty()) continue;
                String layer = s.rules().get(0).extras().get("layer-name").get(0);
                layers.computeIfAbsent(s.parentRuleId() + "|" + layer, k -> new ArrayList<>()).add(s.id());
            }
            List<PolicySnapshot.LayerEnd> ends = layers.entrySet().stream().map(e -> new PolicySnapshot.LayerEnd(e.getKey(),
                    endByName.getOrDefault(e.getKey().substring(e.getKey().indexOf('|') + 1), end), e.getValue())).toList();
            return new PolicySnapshot(new PolicySnapshot.Metadata(name, "source", "source", vendor, "container", "container",
                    name, "2026-12-24T00:00:00Z", "", List.of()).withLayerEnds(ends), sections, objects, failures);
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
    void aCheckPointGreaterThanPortDecidesTheRowAndNoOtherVendorReadsIt() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("high-ports", "Accept", "any", "any", other.tcp(">1023"));
        Cell cell = only(entry("8014", "1023"), other);
        assertEquals(List.of("tcp/8014"), ports(cell, PortVerdict.PASSES));
        assertEquals(List.of("tcp/1023"), ports(cell, PortVerdict.DROPPED));

        Fixture palo = new Fixture("PAN", "FW-CHARLIE-03");
        palo.rule("high-ports", "allow", "any", "any", palo.tcp(">1023"));
        assertEquals(List.of(), ports(only(entry("8014"), palo), PortVerdict.PASSES));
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
        assertEquals("the end of layer Network", result(cell, "tcp/8011-8012").reason());
    }

    @Test
    void denyByDefaultAndDisabledRulesIgnored() {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("off", "Accept", cell("any"), cell("any"), cell("any"), Map.of(), false);

        Cell cell = only(entry("443"), other);

        assertEquals(CellValue.BLOCKED, cell.value());
        assertEquals("the end of layer Network", result(cell, "tcp/443").reason());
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
        assertEquals("the end of layer Network", result(cell, "tcp/8443").reason());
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

    // ------------------------------------------------------------------ rules that might apply are followed both ways

    /** A rule that might apply: whether its install-on reaches this firewall is not proven. */
    private static final Map<String, List<String>> ELSEWHERE = Map.of("install-on", List.of("gw"));

    /** Two ordered layers: the first permits, the second has one rule for port 80 and none for the rest. */
    private static Fixture twoLayers(String secondEnd) {
        Fixture other = cp("FW-BRAVO-02");
        other.rule("network-allow", "Accept", "any", "any", "any").section("CP access layer", null);
        other.rule("web", "Accept", cell("any"), cell("any"), cell(other.tcp("80")),
                Map.of("layer-name", List.of("Application")), true).section("CP access layer", null);
        PolicySnapshot.Rule web = other.sections.get(1).rules().get(0);
        other.sections.set(1, new PolicySnapshot.Section("second", "Second", "CP access layer", null,
                List.of(new PolicySnapshot.Rule(web.id(), web.uuid(), 1, web.name(), true, web.source(), web.destination(),
                        web.service(), web.application(), web.action(), "", "", web.extras()))));
        other.endByName.put("Application", secondEnd);
        return other;
    }

    @Test
    void theReadEndOfTheLastLayerDecidesTheRestAndAnUnreadOneDecidesNothing() {
        Cell dropped = only(entry("443"), twoLayers("drop"));
        assertEquals(CellValue.BLOCKED, dropped.value());
        assertNull(result(dropped, "tcp/443").rule());
        assertEquals("the end of layer Application", result(dropped, "tcp/443").reason());

        Cell accepted = only(entry("443"), twoLayers("accept"));
        assertEquals(CellValue.PASSES, accepted.value());
        assertEquals("network-allow", result(accepted, "tcp/443").rule().name());

        Cell unread = only(entry("443"), twoLayers(null));
        assertEquals(CellValue.UNKNOWN, unread.value());
        assertEquals("implicit cleanup action not collected", result(unread, "tcp/443").reason());
    }

    @Test
    void anAcceptingFirstLayerEndPassesToTheNextLayer() {
        Fixture other = twoLayers("drop");
        other.endByName.put("Network", "accept");
        assertEquals(CellValue.PASSES, only(entry("80"), other).value());
        assertEquals(CellValue.BLOCKED, only(entry("443"), other).value());
    }

    @Test
    void theNameInTheEndReasonIsMaskedAndTheRestKept() {
        assertEquals("the end of layer X; earlier rule 1 might apply too", SourceReachResult.projectedReason(
                "the end of layer Application; earlier rule 1 might apply too", name -> "X"));
        assertEquals("no matching rule", SourceReachResult.projectedReason("no matching rule", name -> "X"));
    }

    private static Fixture elsewhereCp(String name) {
        return cp(name).object("gw", "gateway", List.of(), List.of(), "RESOLVED");
    }

    private static Fixture might(Fixture f, String ruleName, String action, String service) {
        return f.rule(ruleName, action, cell("any"), cell("any"), cell(service), ELSEWHERE, true);
    }

    @Test
    void aPossiblePermitOverAPermitPassesAndSaysSo() {
        Fixture other = might(elsewhereCp("FW-BRAVO-02"), "maybe", "Accept", "any").rule("allow", "Accept", "any", "any", "any");

        Cell cell = only(entry("443"), other);

        assertEquals(CellValue.PASSES, cell.value());
        assertEquals(List.of(), cell.reasons());
        assertEquals("allow", result(cell, "tcp/443").rule().name());
        assertEquals("earlier rule 1 might apply too", result(cell, "tcp/443").reason());
    }

    @Test
    void aPossiblePermitOverADropOrNothingIsUnknown() {
        Fixture explicit = might(elsewhereCp("FW-BRAVO-02"), "maybe", "Accept", "any").rule("deny", "Drop", "any", "any", "any");
        Fixture implicit = might(elsewhereCp("FW-BRAVO-02"), "maybe", "Accept", "any");

        for (Fixture other : List.of(explicit, implicit)) {
            Cell cell = only(entry("443"), other);
            assertEquals(CellValue.UNKNOWN, cell.value());
            assertEquals("maybe", result(cell, "tcp/443").rule().name());
            assertEquals("INSTALL_ON_UNPROVEN", result(cell, "tcp/443").reason());
        }
    }

    @Test
    void aPossibleDropOverADropOrTheImplicitDenyIsDropped() {
        Fixture explicit = might(elsewhereCp("FW-BRAVO-02"), "maybe", "Drop", "any").rule("deny", "Drop", "any", "any", "any");
        Cell cell = only(entry("443"), explicit);
        assertEquals(CellValue.BLOCKED, cell.value());
        assertEquals("deny", result(cell, "tcp/443").rule().name());
        assertEquals("earlier rule 1 might apply too", result(cell, "tcp/443").reason());

        cell = only(entry("443"), might(elsewhereCp("FW-BRAVO-02"), "maybe", "Drop", "any"));
        assertEquals(CellValue.BLOCKED, cell.value());
        assertNull(result(cell, "tcp/443").rule());
        assertEquals("the end of layer Network; earlier rule 1 might apply too", result(cell, "tcp/443").reason());
    }

    @Test
    void severalPossibleRulesNest() {
        Fixture two = elsewhereCp("FW-BRAVO-02");
        might(might(two, "a", "Accept", "any"), "b", "Accept", "any").rule("allow", "Accept", "any", "any", "any");
        Cell cell = only(entry("443"), two);
        assertEquals(CellValue.PASSES, cell.value());
        assertEquals("earlier rule 1 might apply too", result(cell, "tcp/443").reason());

        Fixture mixed = elsewhereCp("FW-BRAVO-02");
        might(might(mixed, "a", "Accept", "any"), "b", "Drop", "any").rule("allow", "Accept", "any", "any", "any");
        cell = only(entry("443"), mixed);
        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals("b", result(cell, "tcp/443").rule().name());

        // The same rules over a drop: the first that would have said otherwise is named.
        Fixture dropped = elsewhereCp("FW-BRAVO-02");
        might(might(dropped, "a", "Accept", "any"), "b", "Drop", "any");
        assertEquals("a", result(only(entry("443"), dropped), "tcp/443").rule().name());
    }

    @Test
    void thePieceIsSplitWhereTheRestDecidesDifferently() {
        Fixture other = elsewhereCp("FW-BRAVO-02");
        might(other, "maybe", "Drop", "any").rule("web", "Accept", "any", "any", other.tcp("80"));

        Cell cell = only(entry("80", "443"), other);

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals(List.of("tcp/80"), ports(cell, PortVerdict.UNKNOWN));
        assertEquals(List.of("tcp/443"), ports(cell, PortVerdict.DROPPED));
    }

    @Test
    void aRuleWithCertainAndPossibleBoxes() {
        for (String action : List.of("Drop", "Accept")) {
            Fixture other = cp("FW-BRAVO-02");
            other.object("ghost", "unresolved", List.of(), List.of(), "UNRESOLVED")
                    .object("half", "group", List.of(other.host("known", "198.51.100.20"), "ghost"), List.of(), "RESOLVED");
            other.rule("half-rule", action, "any", "half", "any").rule("allow", "Accept", "any", "any", "any");
            Fixture entry = entry("443");
            entry.rule("wide", "Accept", "client", entry.net("servers", "198.51.100.0", 24), "tcp-443");

            Cell cell = answer(entry, other).rows().get(1).others().get(0);

            if (action.equals("Accept")) {
                assertEquals(CellValue.PASSES, cell.value());
            } else {
                assertEquals(CellValue.UNKNOWN, cell.value());
                assertEquals(List.of("unresolved object"), cell.reasons());
                assertEquals("198.51.100.20", cell.ports().stream().filter(p -> p.verdict() == PortVerdict.DROPPED)
                        .findFirst().orElseThrow().addresses());
            }
        }
    }

    private static Fixture inline(Fixture f, String parent) {
        return f.section("CP access layer", f.name + "/" + parent);
    }

    private static Fixture entering(Fixture f) {
        return f.rule("enter", "Apply Layer", "any", "any", "any").section("CP access layer", null);
    }

    @Test
    void inlineLayersKeepWhatMightApply() {
        Fixture drop = entering(elsewhereCp("FW-BRAVO-02"));
        inline(might(drop, "maybe", "Drop", "any"), "enter");
        assertEquals(CellValue.BLOCKED, only(entry("443"), drop).value());

        Fixture permit = entering(elsewhereCp("FW-BRAVO-02"));
        inline(might(permit, "maybe", "Accept", "any"), "enter");
        assertEquals(CellValue.UNKNOWN, only(entry("443"), permit).value());

        // A rule above the layer's parent stands above the rules inside the layer too.
        Fixture above = elsewhereCp("FW-BRAVO-02");
        entering(might(above, "outer", "Accept", "any"));
        inline(above.rule("in", "Accept", "any", "any", "any"), "enter");
        Cell cell = only(entry("443"), above);
        assertEquals(CellValue.PASSES, cell.value());
        assertEquals("in", result(cell, "tcp/443").rule().name());

        // Whether a layer that might be entered would pass is not judged.
        Fixture maybeLayer = elsewhereCp("FW-BRAVO-02");
        might(maybeLayer, "maybe-enter", "Apply Layer", "any").rule("allow", "Accept", "any", "any", "any");
        cell = only(entry("443"), maybeLayer);
        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals("maybe-enter", result(cell, "tcp/443").rule().name());
    }

    @Test
    void anEarlierOrderedLayerKeepsItsNoteAndADropStillWins() {
        for (String second : List.of("Accept", "Drop")) {
            Fixture other = might(elsewhereCp("FW-BRAVO-02"), "maybe", "Accept", "any")
                    .rule("allow", "Accept", "any", "any", "any").section("CP access layer", null);
            other.rule("second", second, cell("any"), cell("any"), cell("any"), Map.of("layer-name", List.of("Application")),
                    true).section("CP access layer", null);

            Cell cell = only(entry("443"), other);

            assertEquals(second.equals("Accept") ? CellValue.PASSES : CellValue.BLOCKED, cell.value());
            assertEquals(second.equals("Accept") ? "earlier rule 1 might apply too" : null, result(cell, "tcp/443").reason());
        }
    }

    @Test
    void paloAltoDefaultRulesAreFollowedBothWays() {
        Fixture other = new Fixture("PAN", "FW-ROMEO-03");
        other.rule("maybe", "allow", cell("any"), cell("any"), cell("any"), Map.of("target-selectors", List.of("opaque")), true);
        other.section("shared", null);
        other.rule("intrazone-default", "allow", cell("any"), cell("any"), cell("any"), Map.of("rule-type", List.of("intrazone")),
                true).rule("interzone-default", "deny", cell("any"), cell("any"), cell("any"),
                        Map.of("rule-type", List.of("interzone")), true);
        other.sections.add(new PolicySnapshot.Section("defaults", PolicySnapshot.PAN_LOCAL_DEFAULT, "shared", null,
                List.copyOf(other.rules)));
        other.rules.clear();

        // Zones unknown: either default might be the one.
        assertEquals(CellValue.UNKNOWN, only(entry("443"), other).value());

        Cell known = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry("443").policy(),
                List.of(new SourceReachInput.Policy(other.snapshot(), null,
                        Map.of("lan", List.of("192.0.2.0/24", "198.51.100.0/24"))))))
                .sources().get(0).rows().get(0).others().get(0);
        assertEquals(CellValue.PASSES, known.value());
        assertEquals("intrazone-default", result(known, "tcp/443").rule().name());
    }

    @Test
    void aRuleWithoutCollectedZonesMightApplyWhateverTheZones() {
        Fixture other = new Fixture("PAN", "FW-ROMEO-03");
        other.rule("no-zones", "deny", cell("any"), cell("any"), cell("any"), Map.of("from", List.of()), true)
                .rule("allow", "allow", cell("any"), cell("any"), cell("any"), Map.of(), true);

        Cell cell = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry("443").policy(),
                List.of(new SourceReachInput.Policy(other.snapshot(), null,
                        Map.of("inside", List.of("192.0.2.0/24"), "dmz", List.of("198.51.100.0/24"))))))
                .sources().get(0).rows().get(0).others().get(0);

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals(List.of("zone evidence not collected"), cell.reasons());
    }

    // ------------------------------------------------------------------ against every choice of the possible rules

    /**
     * @param certain  the last octets the rule surely matches; {@code possible} those it could
     * @param action   {@code Accept}, {@code Drop} or {@code Apply Layer}
     * @param child    the rules of its inline layer
     */
    private record Drawn(String action, boolean installOnUnproven, String destination, int[] certain, int[] possible,
            int firstPort, int lastPort, List<Drawn> child) {
    }

    private static final int[] HOSTS = {1, 65, 129, 193};
    private static final int[] PORTS = {22, 80, 443};

    private static List<Drawn> randomLayer(java.util.Random random, Fixture f, boolean mayApply) {
        List<Drawn> out = new ArrayList<>();
        int size = random.nextInt(6);
        for (int i = 0; i < size; i++) {
            String action = mayApply && random.nextInt(5) == 0 ? "Apply Layer" : random.nextBoolean() ? "Accept" : "Drop";
            int pick = random.nextInt(4);
            int k = random.nextInt(4);
            String net = f.net("net-" + k, "198.51.100." + k * 64, 26);
            String destination = switch (pick) {
                case 0 -> "any";
                case 1 -> net;
                case 2 -> "ghost";
                default -> {
                    f.object("half-" + k, "group", List.of(net, "ghost"), List.of(), "RESOLVED");
                    yield "half-" + k;
                }
            };
            int[] certain = pick == 0 ? HOSTS : pick == 2 ? new int[0] : new int[] {HOSTS[k]};
            int[] possible = pick == 1 ? new int[] {HOSTS[k]} : HOSTS;
            int first = random.nextInt(3);
            int last = first + random.nextInt(3 - first);
            out.add(new Drawn(action, random.nextInt(3) == 0, destination, certain, possible, PORTS[first], PORTS[last],
                    action.equals("Apply Layer") ? randomLayer(random, f, false) : List.of()));
        }
        return out;
    }

    private static void write(Fixture f, String prefix, List<Drawn> layer) {
        for (int i = 0; i < layer.size(); i++) {
            Drawn r = layer.get(i);
            f.rule(prefix + i, r.action(), cell("any"), cell(r.destination()),
                    cell(f.tcp(r.firstPort() == r.lastPort() ? "" + r.firstPort() : r.firstPort() + "-" + r.lastPort())),
                    r.installOnUnproven() ? ELSEWHERE : Map.of(), true);
        }
    }

    /** Every verdict some choice of the possibly matching rules gives the packet. */
    private static java.util.Set<PortVerdict> choices(List<Drawn> layer, int at, int host, int port) {
        if (at == layer.size()) return java.util.Set.of(PortVerdict.DROPPED);
        Drawn r = layer.get(at);
        boolean ports = port >= r.firstPort() && port <= r.lastPort();
        boolean possible = ports && java.util.Arrays.stream(r.possible()).anyMatch(h -> h == host);
        if (!possible) return choices(layer, at + 1, host, port);
        boolean certain = !r.installOnUnproven() && java.util.Arrays.stream(r.certain()).anyMatch(h -> h == host);
        java.util.Set<PortVerdict> out = new java.util.HashSet<>();
        if (r.action().equals("Apply Layer")) {
            out.addAll(certain ? choices(r.child(), 0, host, port) : java.util.Set.of(PortVerdict.UNKNOWN));
        } else {
            out.add(r.action().equals("Accept") ? PortVerdict.PASSES : PortVerdict.DROPPED);
        }
        if (!certain) out.addAll(choices(layer, at + 1, host, port));
        return out;
    }

    @Test
    void randomPoliciesAgreeWithEveryChoiceOfThePossibleRules() {
        java.util.Random random = new java.util.Random(20261225);
        for (int round = 0; round < 2000; round++) {
            Fixture f = elsewhereCp("FW-BRAVO-02").object("ghost", "unresolved", List.of(), List.of(), "UNRESOLVED");
            List<Drawn> layer = randomLayer(random, f, true);
            write(f, "r", layer);
            f.section("CP access layer", null);
            for (int i = 0; i < layer.size(); i++) {
                if (!layer.get(i).action().equals("Apply Layer") || layer.get(i).child().isEmpty()) continue;
                write(f, "c" + i + "-", layer.get(i).child());
                inline(f, "r" + i);
            }
            // An empty inline layer has no section to be evaluated by; such a draw says nothing.
            if (layer.isEmpty()
                    || layer.stream().anyMatch(r -> r.action().equals("Apply Layer") && r.child().isEmpty())) continue;

            List<PreparedPolicy.Decided> decided = new PreparedPolicy(f.policy(), null).decide(
                    Intervals.network(SOURCE).orElseThrow(), Intervals.network("198.51.100.0/24").orElseThrow(),
                    PortSet.tcp(22, 443), new PreparedPolicy.Budget(SourceReachInput.DEFAULT_WORK), null);

            for (int host : HOSTS) {
                Intervals address = Intervals.network("198.51.100." + host).orElseThrow();
                for (int port : PORTS) {
                    List<PortVerdict> got = decided.stream().filter(d -> d.piece().destination().intersects(address)
                            && d.piece().ports().intersects(Intervals.of(Intervals.PORT_MAX, port, port)))
                            .map(PreparedPolicy.Decided::verdict).toList();
                    java.util.Set<PortVerdict> all = choices(layer, 0, host, port);
                    PortVerdict expected = all.size() == 1 ? all.iterator().next() : PortVerdict.UNKNOWN;
                    assertEquals(List.of(expected), got, "round " + round + " host " + host + " port " + port + " " + layer);
                }
            }
        }
    }

    @Test
    void aLayerOfManyRulesIsPreparedOnceNotOncePerRule() {
        Fixture other = elsewhereCp("FW-BRAVO-02");
        for (int i = 1; i <= 20_000; i++) other.rule("rule-" + i, "Drop", "any", "any", "any");
        SourceReachInput.Policy policy = other.policy();

        // Comparing the sections by their rules took 20,000 x 20,000 steps: minutes, not seconds.
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(TestTimeouts.scaled(java.time.Duration.ofSeconds(20)),
                () -> new PreparedPolicy(policy, null));
    }

    @Test
    void manyPossibleRulesStayCheap() {
        Fixture other = elsewhereCp("FW-BRAVO-02");
        for (int i = 1; i <= 500; i++) might(other, "maybe-" + i, i % 2 == 0 ? "Drop" : "Accept", other.tcp("" + (1000 + i)));
        other.rule("allow", "Accept", "any", "any", "any");

        Cell cell = only(entry("1-2000"), other);

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertTrue(!cell.reasons().contains(PreparedPolicy.WORK_LIMIT));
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

    @Test
    void theRowLimitIsSpentOnTheRulesTheAddressProvesFirstAndEachGroupSaysWhatItLeftOut() {
        Fixture entry = cp("FW-ALFA-01");
        entry.object("staff", "access-role", List.of(), List.of("networks: any"), "DYNAMIC");
        String client = entry.host("client", SOURCE);
        String https = entry.tcp("443");
        // 800 rows, 680 of them from rules of named users; every address-proven rule comes late among them.
        for (int i = 0; i < 800; i++) {
            boolean proven = i % 20 >= 17;
            entry.rule("rule-" + i, "Accept", proven ? client : "staff",
                    entry.host("host-" + i, "198.51." + (100 + i / 250) + "." + (i % 250)), https);
        }

        SourceAnswer answer = SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry.policy(), List.of(),
                List.of(), null, SourceReachInput.DEFAULT_WORK, 200)).sources().get(0);

        List<Row> proven = answer.rows().stream().filter(r -> !r.needsUser()).toList();
        assertEquals(120, proven.size(), "every address-proven rule is in the answer");
        assertTrue(proven.stream().allMatch(Row::sourceProven));
        assertEquals(proven, answer.rows().subList(0, 120), "and comes first");
        assertEquals(80, answer.rows().stream().filter(Row::needsUser).count());
        assertEquals(0, answer.rowsLeftOut());
        assertEquals(600, answer.userRowsLeftOut());
        assertEquals(800, answer.entryRules());
        assertEquals(680, answer.userEntryRules());
    }

    @Test
    void aRoleBesideAHostThatHoldsTheSourceNeedsNoUser() {
        Fixture entry = cp("FW-ALFA-01");
        entry.object("staff", "access-role", List.of(), List.of("networks: any"), "DYNAMIC");
        entry.rule("either", "Accept", cell("staff", entry.host("client", SOURCE)),
                cell(entry.host("server", "198.51.100.20")), cell(entry.tcp("443")), Map.of(), true);

        Row row = answer(entry).rows().get(0);

        assertTrue(!row.needsUser() && row.sourceProven());
    }

    @Test
    void aLaterOrderedLayerThatIsNotKnownSaysPerLayerWhatIsKnown() {
        Fixture entry = cp("FW-ALFA-01");
        String client = entry.host("client", SOURCE);
        String server = entry.host("server", "198.51.100.20");
        entry.rule("web", "Accept", client, server, entry.tcp("443"));
        entry.section("CP access layer", null);
        entry.object("moving", "dynamic-object", List.of(), List.of(), "DYNAMIC");
        entry.rule("apps", "Accept", cell("any"), cell("moving"), cell("any"), Map.of("layer-name", List.of("Apps")), true);

        Cell cell = answer(entry).rows().stream().filter(r -> r.destination().equals("server")).findFirst().orElseThrow()
                .entry();

        assertEquals(CellValue.UNKNOWN, cell.value());
        assertEquals(2, cell.layers().size());
        assertEquals("web", cell.layers().get(0).permits().get(0).name());
        assertTrue(cell.layers().get(0).unknown().isEmpty());
        assertEquals("Apps", cell.layers().get(1).name());
        assertEquals(List.of("dynamic or unsupported object type"), cell.layers().get(1).unknown());
        assertTrue(cell.layers().get(1).permits().isEmpty() && cell.layers().get(1).drops().isEmpty());
    }

    // ------------------------------------------------------------------ a cluster object read from its members

    private static final String MEMBERS_NOTE =
            "rule 1 passed over: the cluster's own addresses, read from its members on 2026-12-25";

    /** A stealth rule naming two complete member objects and the cluster object (or all but it), then a permit. */
    private static Fixture stealthed(boolean negated) {
        Fixture policy = cp("FW-TANGO-04");
        for (int i = 1; i <= 2; i++) {
            policy.object("member-" + i, "gateway", List.of(), List.of("ipv4-address: 192.0.2.10" + i,
                    "gateway-ipv4: 192.0.2.10" + i, "gateway-addresses: complete"), "RESOLVED");
        }
        policy.object("cluster", "gateway", List.of(), List.of("ipv4-address: 192.0.2.100"), "RESOLVED");
        PolicySnapshot.Cell protectedCell = negated ? not("cluster") : cell("member-1", "member-2", "cluster");
        policy.rule("stealth", "Drop", cell("any"), protectedCell, cell("any"), Map.of(), true);
        return policy.rule("web", "Accept", "any", "any", policy.tcp("443"));
    }

    /** What that policy says of traffic to one address or /24 network the entry policy permits. */
    private static Cell behindStealth(Fixture other, String destination, boolean bounded) {
        Map<String, SourceReachInput.MemberBound> bounds = bounded ? Map.of("cluster", new SourceReachInput.MemberBound(
                List.of("192.0.2.100", "192.0.2.101", "192.0.2.102", "203.0.113.1", "203.0.113.2"),
                java.time.LocalDate.parse("2026-12-25"))) : Map.of();
        Fixture entry = cp("FW-ALFA-01");
        String target = destination.endsWith("/24")
                ? entry.net("target", destination.substring(0, destination.length() - 3), 24)
                : entry.host("target", destination);
        entry.rule("permit", "Accept", entry.host("client", SOURCE), target, entry.tcp("443"));
        return SourceReachEvaluator.evaluate(new SourceReachInput(List.of(SOURCE), entry.policy(),
                List.of(new SourceReachInput.Policy(other.snapshot(), null, null, bounds)))).sources().get(0).rows().get(0)
                .others().get(0);
    }

    @Test
    void aClusterObjectReadFromItsMembersPassesTheStealthRuleOverForAnotherDestination() {
        Cell unread = behindStealth(stealthed(false), "198.51.100.20", false);
        assertEquals(CellValue.UNKNOWN, unread.value());
        assertEquals(List.of("dynamic or unsupported object type"), unread.reasons());

        Cell read = behindStealth(stealthed(false), "198.51.100.20", true);

        assertEquals(CellValue.PASSES, read.value());
        assertEquals("web", result(read, "tcp/443").rule().name());
        assertEquals(MEMBERS_NOTE, result(read, "tcp/443").reason());
    }

    @Test
    void aDestinationThatIsOrHoldsOneOfTheClustersAddressesStaysUnknown() {
        // The virtual address, and an address only a member's inventory holds.
        for (String address : List.of("192.0.2.100", "203.0.113.2")) {
            Cell cell = behindStealth(stealthed(false), address, true);
            assertEquals(CellValue.UNKNOWN, cell.value(), address);
            assertEquals(List.of("dynamic or unsupported object type"), cell.reasons(), address);
            assertEquals("stealth", result(cell, "tcp/443").rule().name(), address);
        }

        Cell wide = behindStealth(stealthed(false), "203.0.113.0/24", true);

        assertEquals(CellValue.UNKNOWN, wide.value());
        // Only the two addresses of the bound are in doubt; the rest of the network is passed over to the permit.
        assertEquals("203.0.113.1 - 203.0.113.2", wide.ports().stream().filter(p -> p.verdict() == PortVerdict.UNKNOWN)
                .findFirst().orElseThrow().addresses());
        assertEquals(MEMBERS_NOTE, wide.ports().stream().filter(p -> p.verdict() == PortVerdict.PASSES).findFirst()
                .orElseThrow().reason());
    }

    @Test
    void aNegatedClusterObjectTakesNoBoundFromItsMembers() {
        // A certain drop of everything but the cluster would need the bound to prove a match.
        assertEquals(CellValue.UNKNOWN, behindStealth(stealthed(true), "198.51.100.20", true).value());
    }
}
