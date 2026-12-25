package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosDeviceParsers.Feature;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosDeviceParsers.FeatureState;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead.NotRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers.NextHopKind;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers.Path;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers.RouteSource;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers.UpDown;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue.Unknown;

/** Synthetic answers only. */
class NxosParsersTest {

    private static final String VERSION = """
            {"header_str":"synthetic","host_name":"SW-TANGO-04","proc_board_id":" SYN0BOARD1 ",
             "nxos_ver_str":"9.3(1)","kickstart_ver_str":"9.3(1)",
             "TABLE_package_list":{"ROW_package_list":{"package_id":{}}}}""";
    private static final String INVENTORY = """
            {"TABLE_inv":{"ROW_inv":[
              {"name":"Chassis","desc":"synthetic","productid":"N9K-SYNTH","serialnum":"SYN0CHASSIS1"},
              {"name":"Slot 1","productid":"N9K-LC","serialnum":"SYN0MODULE1"}]}}""";
    private static final String FEATURES = """
            {"TABLE_cfcFeatureCtrlTable":{"ROW_cfcFeatureCtrlTable":[
              {"cfcFeatureCtrlName2":"hsrp_engine","cfcFeatureCtrlOpStatus2":"enabled"},
              {"cfcFeatureCtrlName2":"vrrp","cfcFeatureCtrlOpStatus2":"disabled"},
              {"cfcFeatureCtrlName2":"vrrpv3","cfcFeatureCtrlOpStatus2":"enabled"},
              {"cfcFeatureCtrlName2":"vpc","cfcFeatureCtrlOpStatus2":"disabled"},
              {"cfcFeatureCtrlName2":"nat","cfcFeatureCtrlOpStatus2":"sleeping"},
              {"cfcFeatureCtrlName2":"interface-vlan","cfcFeatureCtrlOpStatus2":"enabled(not-running)"},
              {"cfcFeatureCtrlName2":"bgp","cfcFeatureCtrlOpStatus2":"enabled"}]}}""";
    private static final String VDC = """
            {"TABLE_vdc":{"ROW_vdc":{"vdc_id":"1","vdc_name":"SW-TANGO-04","state":"active"}}}""";
    private static final String VRF = """
            {"TABLE_vrf":{"ROW_vrf":[
              {"vrf_name":"default","vrf_id":1,"vrf_state":"Up","vrf_reason":"--"},
              {"vrf_name":"VRF-TANGO","vrf_id":"3","vrf_state":"Paused"}]}}""";
    private static final String INTERFACES = """
            {"TABLE_intf":{"ROW_intf":[
              {"intf-name":"Vlan10","vrf-name-out":"default","prefix":"192.0.2.2","masklen":24,
               "admin-state":"up","link-state":"up","proto-state":"down"},
              {"intf-name":"Vlan11","vrf-name-out":"default","admin-state":"testing"}]}}""";
    private static final String ROUTES = """
            {"TABLE_vrf":{"ROW_vrf":[
              {"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":[
                 {"ipprefix":"198.51.100.0/24","ucast-nhops":"2","attached":"FALSE","TABLE_path":{"ROW_path":[
                    {"ipnexthop":"192.0.2.1","ifname":"Vlan10","clientname":"ospf-1","pref":"110","metric":20,"ubest":"TRUE"},
                    {"ipnexthop":"192.0.2.3","ifname":"Vlan10","clientname":"ospf-1","pref":"110","metric":"20","ubest":"TRUE"},
                    {"ipnexthop":"192.0.2.9%VRF-TANGO","clientname":"bgp-65000","ubest":"FALSE"}]}},
                 {"ipprefix":"203.0.113.0/24","attached":"FALSE","TABLE_path":{"ROW_path":
                    {"ifname":"Null0","clientname":"static","ubest":"TRUE"}}},
                 {"ipprefix":"192.0.2.0/24","attached":"TRUE","TABLE_path":{"ROW_path":
                    {"ifname":"Vlan10","clientname":"mystery","ubest":"TRUE"}}}]}}}},
              {"vrf-name-out":"VRF-TANGO","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":
                 {"ipprefix":"198.51.100.0/24","attached":"FALSE","TABLE_path":{"ROW_path":
                    {"ipnexthop":"192.0.2.65","clientname":"static","ubest":"TRUE"}}}}}}},
              {"vrf-name-out":"VRF-EMPTY"}]}}""";
    private static final String HSRP = """
            *:IPv6 group   #:group belongs to a bundle
                                 P indicates configured to preempt.
                                 |
             Interface   Grp  Prio P State    Active addr      Standby addr     Group addr
              Vlan10      10   150  P Active   local            192.0.2.3        192.0.2.1       (conf)
              Vlan11      11   100    Standby  192.0.2.3        local            192.0.2.129     (conf)
              Vlan12      12 * 101  P Dreaming local            unknown          fe80::1 (impl auto EUI64)
            """;

    private static final List<Function<String, NxosRead<?>>> JSON_PARSERS = List.of(NxosDeviceParsers::version,
            NxosDeviceParsers::inventory, NxosDeviceParsers::features, NxosDeviceParsers::vdcs, NxosRoutingParsers::vrfs,
            NxosRoutingParsers::interfaces, NxosRoutingParsers::routes);
    private static final List<String> JSON_ANSWERS =
            List.of(VERSION, INVENTORY, FEATURES, VDC, VRF, INTERFACES, ROUTES);

    @Test
    void readsTheSwitchFacts() {
        var version = NxosDeviceParsers.version(VERSION).value();
        assertEquals("SYN0BOARD1", version.boardId());
        assertEquals("9.3(1)", version.nxosVersion().value());

        var chassis = NxosDeviceParsers.inventory(INVENTORY).value();
        assertEquals("SYN0CHASSIS1", chassis.serial());
        assertEquals("N9K-SYNTH", chassis.model().value());

        var features = NxosDeviceParsers.features(FEATURES).value().states();
        assertEquals(FeatureState.ENABLED, features.get(Feature.HSRP).value());
        assertEquals(FeatureState.ENABLED, features.get(Feature.VRRP).value());
        assertEquals(FeatureState.DISABLED, features.get(Feature.VPC).value());
        assertEquals(FeatureState.ENABLED_NOT_RUNNING, features.get(Feature.INTERFACE_VLAN).value());
        assertEquals(Unknown.UNKNOWN_WORD, features.get(Feature.NAT).unknown());
        assertEquals(Unknown.NOT_LISTED, features.get(Feature.PBR).unknown());

        var vdcs = NxosDeviceParsers.vdcs(VDC).value().vdcs();
        assertEquals(1, vdcs.size());
        assertEquals("1", vdcs.get(0).id().value());
        assertTrue(vdcs.get(0).state().known());
    }

    @Test
    void readsVrfsAndInterfacesAndKeepsUnknownAsUnknown() {
        var vrfs = NxosRoutingParsers.vrfs(VRF).value().vrfs();
        assertEquals(UpDown.UP, vrfs.get(0).state().value());
        assertEquals("1", vrfs.get(0).id().value());
        assertEquals(Unknown.UNKNOWN_WORD, vrfs.get(1).state().unknown());

        var interfaces = NxosRoutingParsers.interfaces(INTERFACES).value().interfaces();
        assertEquals("192.0.2.2", interfaces.get(0).address().value());
        assertEquals(24L, interfaces.get(0).prefixLength().value());
        assertEquals(UpDown.DOWN, interfaces.get(0).protocolState().value());
        assertEquals(Unknown.MISSING, interfaces.get(1).address().unknown());
        assertEquals(Unknown.UNKNOWN_WORD, interfaces.get(1).adminState().unknown());
        assertEquals(Unknown.MISSING, interfaces.get(1).linkState().unknown());
    }

    @Test
    void readsRoutesWithSeveralNextHopsAndTheSamePrefixInTwoVrfs() {
        var vrfs = NxosRoutingParsers.routes(ROUTES).value().vrfs();
        var first = vrfs.get(0).routes().value();
        var ecmp = first.get(0);
        assertEquals("198.51.100.0/24", ecmp.prefix().value());
        assertEquals(3, ecmp.paths().size());
        assertTrue(ecmp.ecmp().value());
        assertEquals(RouteSource.OSPF, ecmp.paths().get(1).source().value());
        assertEquals(20L, ecmp.paths().get(1).metric().value());
        Path other = ecmp.paths().get(2);
        assertEquals(NextHopKind.NEXT_HOP_OTHER_CONTEXT, other.kind().value());
        assertEquals("192.0.2.9", other.nextHop().value());
        assertEquals("VRF-TANGO", other.nextHopVrf().value());
        assertEquals(RouteSource.BGP, other.source().value());
        assertEquals(Unknown.MISSING, other.preference().unknown());

        assertEquals(NextHopKind.NULL, first.get(1).paths().get(0).kind().value());
        assertEquals(NextHopKind.INTERFACE, first.get(2).paths().get(0).kind().value());
        assertTrue(first.get(2).attached().value());
        assertEquals(Unknown.UNKNOWN_WORD, first.get(2).paths().get(0).source().unknown());

        var second = vrfs.get(1).routes().value();
        assertEquals("198.51.100.0/24", second.get(0).prefix().value());
        assertEquals("192.0.2.65", second.get(0).paths().get(0).nextHop().value());
        assertFalse(second.get(0).ecmp().value());
        // No prefix table is not "no routes".
        assertEquals(Unknown.MISSING, vrfs.get(2).routes().unknown());
    }

    @Test
    void readsEigrpByItsWordForInternalAndExternalPathsAndLeavesAnUnlistedWordUnknown() {
        var routes = NxosRoutingParsers.routes("""
                {"TABLE_vrf":{"ROW_vrf":{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4",
                 "TABLE_prefix":{"ROW_prefix":{"ipprefix":"198.51.100.0/24","TABLE_path":{"ROW_path":[
                    {"ipnexthop":"192.0.2.1","clientname":"eigrp-19","type":"internal","pref":"90"},
                    {"ipnexthop":"192.0.2.3","clientname":"eigrp-TANGO","type":"external","pref":"170"},
                    {"ipnexthop":"192.0.2.5","clientname":"mystery-19","pref":"90"},
                    {"ipnexthop":"192.0.2.7","clientname":"eigrp","pref":"170"}]}}}}}}}}""");
        var paths = routes.value().vrfs().get(0).routes().value().get(0).paths();
        assertEquals(NxosRoutingParsers.RouteSource.EIGRP, paths.get(0).source().value());
        assertEquals(NxosRoutingParsers.RouteSource.EIGRP, paths.get(1).source().value());
        assertEquals(Unknown.UNKNOWN_WORD, paths.get(2).source().unknown(), "the preference never decides");
        assertEquals(Unknown.UNKNOWN_WORD, paths.get(3).source().unknown(), "a process word without a tag is not listed");
    }

    @Test
    void readsTheDocumentedHsrpTable() {
        var groups = NxosHsrpBriefParser.parse(HSRP).value().groups();
        assertEquals(3, groups.size());
        assertEquals("Vlan10", groups.get(0).interfaceName());
        assertEquals(NxosHsrpBriefParser.State.ACTIVE, groups.get(0).state().value());
        assertTrue(groups.get(0).preempt());
        assertEquals("192.0.2.1", groups.get(0).virtualAddress().value());
        assertFalse(groups.get(1).preempt());
        assertEquals(NxosHsrpBriefParser.State.STANDBY, groups.get(1).state().value());
        assertTrue(groups.get(2).ipv6());
        assertEquals(101, groups.get(2).priority().value());
        assertEquals(Unknown.UNKNOWN_WORD, groups.get(2).state().unknown());
    }

    @Test
    void refusesAnyOtherHsrpLayout() {
        assertEquals(NotRead.EMPTY, NxosHsrpBriefParser.parse("  \n").notRead());
        assertEquals(NotRead.COMMAND_REFUSED, NxosHsrpBriefParser.parse("% Invalid command").notRead());
        assertEquals(NotRead.LAYOUT_MISMATCH,
                NxosHsrpBriefParser.parse(HSRP.replace("Prio P State", "Priority State")).notRead());
        // Cut inside the last row, and cut right after the header.
        assertEquals(NotRead.LAYOUT_MISMATCH,
                NxosHsrpBriefParser.parse(HSRP.substring(0, HSRP.indexOf("unknown"))).notRead());
        assertEquals(NotRead.LAYOUT_MISMATCH,
                NxosHsrpBriefParser.parse(HSRP.substring(0, HSRP.indexOf("  Vlan10"))).notRead());
        assertEquals(NotRead.SECRET_SHAPED, NxosHsrpBriefParser.parse(HSRP + "Authentication text x\n").notRead());
        assertEquals(NotRead.OVER_LIMIT,
                NxosHsrpBriefParser.parse("x".repeat(NxosAnswerText.MAX_CHARS + 1)).notRead());
        String row = "Vlan10 10 150 P Active local unknown 192.0.2.1 (conf)\n";
        assertEquals(NotRead.TOO_MANY, NxosHsrpBriefParser
                .parse(HSRP + row.repeat(NxosHsrpBriefParser.MAX_GROUPS)).notRead());
    }

    @Test
    void everyJsonParserReadsRejoinsAndRefusesTheSameWay() {
        for (int i = 0; i < JSON_PARSERS.size(); i++) {
            var parser = JSON_PARSERS.get(i);
            String good = JSON_ANSWERS.get(i).replace("\n", "");
            assertTrue(parser.apply(good).read(), "good " + i);
            // A line the terminal broke, even inside a word.
            assertTrue(parser.apply(good.substring(0, 7) + "\r\n" + good.substring(7)).read(), "rejoined " + i);
            assertEquals(NotRead.NOT_ONE_OBJECT, parser.apply(good.substring(0, good.length() - 2)).notRead());
            assertEquals(NotRead.NOT_ONE_OBJECT, parser.apply(good + good).notRead());
            assertEquals(NotRead.NOT_ONE_OBJECT, parser.apply("note " + good).notRead());
            assertEquals(NotRead.COMMAND_REFUSED, parser.apply("% Invalid command at '^' marker.").notRead());
            assertEquals(NotRead.EMPTY, parser.apply("").notRead());
            assertEquals(NotRead.EMPTY, parser.apply(null).notRead());
            assertEquals(NotRead.OVER_LIMIT, parser.apply("{".repeat(NxosAnswerText.MAX_CHARS + 1)).notRead());
            assertEquals(NotRead.NOT_ONE_OBJECT, parser.apply("{\"a\":1,\"a\":2}").notRead());
            assertEquals(NotRead.NOT_ONE_OBJECT, parser.apply("{\"a\":" + "[".repeat(40) + "]".repeat(40) + "}").notRead());
            assertEquals(NotRead.SECRET_SHAPED, parser.apply("{\"sh_authentication_data\":\"x\"}").notRead());
            assertEquals(NotRead.TABLE_SHAPE, parser.apply("{\"TABLE_vrf\":{}}").notRead());
            assertEquals(NotRead.TABLE_SHAPE, parser.apply("{\"TABLE_vrf\":{\"ROW_vrf\":[1]}}").notRead());
        }
    }

    @Test
    void anEntryNameInsideQuotationMarksIsTheSameEntry() {
        String quoted = INVENTORY.replace("\"Chassis\"", "\"\\\"Chassis\\\"\"").replace("\"Slot 1\"", "\"\\\"Slot 1\\\"\"");
        assertEquals("SYN0CHASSIS1", NxosDeviceParsers.inventory(quoted).value().serial());
        assertEquals(NotRead.AMBIGUOUS, NxosDeviceParsers.inventory(quoted.replace("Slot 1", "Chassis")).notRead());
        assertEquals(NotRead.IDENTITY_MISSING, NxosDeviceParsers.inventory(quoted.replace("Chassis", "Chassis 1")).notRead());
    }

    @Test
    void identityAndTablesAreNeverGuessed() {
        assertEquals(NotRead.IDENTITY_MISSING, NxosDeviceParsers.version("{\"proc_board_id\":7}").notRead());
        assertEquals(NotRead.IDENTITY_MISSING, NxosDeviceParsers.version("{\"proc_board_id\":\" \"}").notRead());
        assertEquals(NotRead.IDENTITY_MISSING,
                NxosDeviceParsers.inventory(INVENTORY.replace("\"Chassis\"", "\"Frame\"")).notRead());
        assertEquals(NotRead.IDENTITY_MISSING,
                NxosDeviceParsers.inventory(INVENTORY.replace("\"SYN0CHASSIS1\"", "12")).notRead());
        assertEquals(NotRead.AMBIGUOUS, NxosDeviceParsers.inventory(INVENTORY.replace("Slot 1", "Chassis")).notRead());
        var conflict = NxosDeviceParsers.version(VERSION.replace("\"kickstart_ver_str\":\"9.3(1)\"",
                "\"kickstart_ver_str\":\"7.0(3)\"")).value();
        assertEquals(Unknown.CONFLICT, conflict.nxosVersion().unknown());
        assertNull(conflict.nxosVersion().value());
        assertEquals(NotRead.TABLE_MISSING, NxosRoutingParsers.vrfs("{}").notRead());
        assertEquals(NotRead.TABLE_MISSING, NxosRoutingParsers.interfaces("{}").notRead());
        assertEquals(NotRead.TABLE_MISSING, NxosRoutingParsers.routes("{}").notRead());
        assertEquals(NotRead.TOO_MANY, NxosDeviceParsers.vdcs("{\"TABLE_vdc\":{\"ROW_vdc\":["
                + "{},".repeat(NxosDeviceParsers.MAX_VDCS) + "{}]}}").notRead());
    }
}
