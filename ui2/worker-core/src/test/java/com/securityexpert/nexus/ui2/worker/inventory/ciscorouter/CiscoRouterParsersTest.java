package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterAnswer.Outcome;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterGatewayParsers.Group;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterInterfaceParser.Address;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterInterfaceParser.Interface;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterInterfaceParser.Interfaces;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.NextHopKind;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.Path;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.Route;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.Routes;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.Source;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser.Table;

/** Synthetic answers only, built from the line shapes of the 2026-12-26 trial. */
class CiscoRouterParsersTest {

    private static final String DATE = "Sat Dec 26 10:00:00.123 UTC\n";
    private static final String REFUSED = DATE + "            ^\n% Invalid input detected at '^' marker.\n";

    private static final String XR_VERSION = DATE + """
            Cisco IOS XR Software, Version 7.3.2
            Copyright (c) 2013-2021 by Cisco Systems, Inc.
            Build Information:
             Built By     : builder
             Built On     : Sat Dec 26 10:00:00 UTC 2026
              Version      : 7.3.2
            cisco ASR9K () processor
            FW-TANGO-04 uptime is 1 year, 2 weeks, 3 hours, 4 minutes
            """;
    private static final String IOS_VERSION = """
            Cisco IOS XE Software, Version 17.03.04a
            Cisco IOS Software [Amsterdam], ASR1000 Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.4a, RELEASE SOFTWARE (fc2)
            Technical Support: http://www.cisco.com/techsupport
            ROM: 16.9(4r)
            cisco ASR1001-X (1NG) processor (revision 1NG) with 3755125K/6147K bytes of memory.
            Processor board ID SYNTHBOARD1
            """;

    @Test
    void versionAndModelOfBothKinds() {
        var xr = RouterIdentityParsers.version(RouterKind.IOS_XR, XR_VERSION);
        assertEquals(Outcome.READ, xr.outcome());
        assertEquals(Optional.of("7.3.2"), xr.value().softwareVersion());
        assertEquals(Optional.of("ASR9K"), xr.value().model());
        assertEquals(0, xr.unreadableLines());
        var ios = RouterIdentityParsers.version(RouterKind.IOS, IOS_VERSION);
        assertEquals(Optional.of("17.03.04a"), ios.value().softwareVersion());
        assertEquals(Optional.of("ASR1001-X"), ios.value().model());
    }

    @Test
    void emptyRefusedAndSecretShapedAnswersHoldNoValue() {
        assertEquals(Outcome.EMPTY, RouterIdentityParsers.version(RouterKind.IOS_XR, DATE).outcome());
        assertEquals(Outcome.EMPTY, RouterRouteParser.parse("").outcome());
        var refused = RouterRouteParser.parse(REFUSED);
        assertEquals(Outcome.NOT_READABLE, refused.outcome());
        assertNull(refused.value());
        assertEquals(2, refused.unreadableLines());
        assertEquals(Outcome.NOT_READABLE, RouterInterfaceParser.parse(RouterKind.IOS_XR, REFUSED).outcome());
        assertEquals(Outcome.NOT_READABLE, RouterGatewayParsers.hsrp(REFUSED).outcome());
        assertEquals(Outcome.NOT_READABLE, RouterSizeCounts.answer(Row.XR6, REFUSED).outcome());
        String secret = "snmp " + "commu" + "nity synthetic";
        assertEquals(Outcome.NOT_READABLE, RouterIdentityParsers.version(RouterKind.IOS_XR, XR_VERSION + secret).outcome());
    }

    @Test
    void theChassisSerialIsTheRackOrChassisEntryOnly() {
        String xr = DATE + """
                NAME: "0/RSP0", DESCR: "ASR 9000 Route Switch Processor"
                PID: SYNTH-RSP          , VID: V01, SN: SYNTHSER0002
                NAME: "Rack 0", DESCR: "ASR 9006 Chassis"
                PID: SYNTH-CHASSIS       , VID: V01, SN: 00SynthSer0001
                """;
        var read = RouterIdentityParsers.inventory(RouterKind.IOS_XR, xr);
        assertEquals(Optional.of("00SynthSer0001"), read.value().chassisSerial());
        assertEquals(4, read.readLines());
        String two = xr + "NAME: \"Rack 1\", DESCR: \"ASR 9006 Chassis\"\nPID: SYNTH-CHASSIS, VID: V01, SN: SYNTHSER0003\n";
        assertEquals(Optional.empty(), RouterIdentityParsers.inventory(RouterKind.IOS_XR, two).value().chassisSerial());

        String ios = """
                NAME: "Chassis", DESCR: "Cisco ASR1001-X Chassis"
                PID: SYNTH-CHASSIS      , VID: V02  , SN: SYNTHSER0001
                NAME: "Power Supply Module 0", DESCR: "Cisco ASR1001 AC Power Supply"
                PID: SYNTH-PSU      , VID:      , SN:
                """;
        assertEquals(Optional.of("SYNTHSER0001"),
                RouterIdentityParsers.inventory(RouterKind.IOS, ios).value().chassisSerial());
        String none = ios.replace("\"Chassis\"", "\"Slot 1\"");
        assertEquals(Optional.empty(), RouterIdentityParsers.inventory(RouterKind.IOS, none).value().chassisSerial());
        var cut = RouterIdentityParsers.inventory(RouterKind.IOS, ios + "NAME: \"module R0\", DESCR: \"x\"");
        assertEquals(1, cut.unreadableLines());
    }

    private static final String XR_INTERFACES = DATE + """
            Bundle-Ether10.100 is Up, ipv4 protocol is Up
              Vrf is default (vrfid 0x60000000)
              Internet address is 192.0.2.1/24
              Secondary address 198.51.100.1/25
              MTU is 1514 (1500 is available to IP)
              Helper address is not set
              Multicast reserved groups joined: 224.0.0.2 224.0.0.1
                  224.0.0.102
              Outgoing access list is not set
              Inbound  common access list is not set, access list is ACL-TANGO-IN
              Table Id is 0xe0000000
            TenGigE0/0/0/1 is Shutdown, ipv4 protocol is Down
            Vrf is CUST-ROMEO-01 (vrfid 0x60000001)
              Internet protocol processing disabled
            """;

    @Test
    void xrInterfacesWithSecondaryVrfAndAccessListFacts() {
        var answer = RouterInterfaceParser.parse(RouterKind.IOS_XR, XR_INTERFACES);
        assertEquals(Outcome.READ, answer.outcome());
        assertEquals(0, answer.unreadableLines());
        Interface first = answer.value().interfaces().get(0);
        assertEquals("Bundle-Ether10.100", first.name());
        assertEquals(Optional.of(RouterInterfaceParser.State.UP), first.state());
        assertEquals(Optional.of(RouterInterfaceParser.State.UP), first.protocolState());
        assertEquals(Optional.of("default"), first.vrf());
        assertEquals(Optional.of(List.of(new Address("192.0.2.1", 24, false), new Address("198.51.100.1", 25, true))),
                first.addresses());
        assertEquals(Optional.of(true), first.inboundAcl());
        assertEquals(Optional.of(false), first.outboundAcl());
        assertFalse(answer.value().toString().contains("ACL-TANGO-IN"));
        Interface down = answer.value().interfaces().get(1);
        assertEquals(Optional.of(RouterInterfaceParser.State.ADMIN_DOWN), down.state());
        assertEquals(Optional.of(RouterInterfaceParser.State.DOWN), down.protocolState());
        assertEquals(Optional.of("CUST-ROMEO-01"), down.vrf());
        assertEquals(Optional.of(List.of()), down.addresses());
        assertEquals(Optional.empty(), down.inboundAcl());
    }

    @Test
    void equalInterfaceReadsAreStoredOnceAndACutBlockIsNotConcluded() {
        Interfaces read = RouterInterfaceParser.parse(RouterKind.IOS_XR, XR_INTERFACES).value();
        assertEquals(read, read.merge(read));
        String cut = XR_INTERFACES.substring(0, XR_INTERFACES.indexOf("  Internet address is 192"));
        Interface partial = RouterInterfaceParser.parse(RouterKind.IOS_XR, cut).value().interfaces().get(0);
        assertFalse(partial.complete());
        assertEquals(Optional.empty(), partial.addresses());
        assertEquals(Optional.empty(), partial.outboundAcl());
        Interfaces merged = new Interfaces(List.of(partial)).merge(read);
        assertEquals(read, merged);
    }

    @Test
    void iosInterfacesWithAndWithoutARoutingTableLine() {
        String ios = """
                GigabitEthernet0/0/0 is up, line protocol is up
                  Internet address is 192.0.2.1/30
                  Broadcast address is 255.255.255.255
                  Outgoing Common access list is not set
                  Outgoing access list is not set
                  Inbound Common access list is not set
                  Inbound  access list is 101
                  BGP Policy Mapping is disabled
                GigabitEthernet0/0/1 is administratively down, line protocol is down
                  Internet protocol processing disabled
                Loopback0 is up, line protocol is up
                Internet address is 198.51.100.9/32
                  VPN Routing/Forwarding "CUST-ROMEO-01"
                  BGP Policy Mapping is disabled
                Vlan10 is up, line protocol is up
                  Internet address is 198.51.100.129/25
                """;
        List<Interface> read = RouterInterfaceParser.parse(RouterKind.IOS, ios).value().interfaces();
        assertEquals(Optional.of("default"), read.get(0).vrf());
        assertEquals(Optional.of(true), read.get(0).inboundAcl());
        assertEquals(Optional.of(false), read.get(0).outboundAcl());
        assertEquals(Optional.of(RouterInterfaceParser.State.ADMIN_DOWN), read.get(1).state());
        assertEquals(Optional.of(List.of()), read.get(1).addresses());
        assertEquals(Optional.empty(), read.get(1).vrf());
        assertEquals(Optional.of("CUST-ROMEO-01"), read.get(2).vrf());
        // The last block may be cut before its routing table line.
        assertEquals(Optional.empty(), read.get(3).vrf());
    }

    @Test
    void anUnreadableAddressOrHeaderIsCountedNotGuessed() {
        String text = """
                Vlan10 is up, line protocol is up
                  Internet address is 192.0.2.999/24
                Vlan11 is up or so, line protocol is
                  Internet address is 192.0.2.1/24
                """;
        var answer = RouterInterfaceParser.parse(RouterKind.IOS, text);
        assertEquals(1, answer.value().interfaces().size());
        assertEquals(Optional.empty(), answer.value().interfaces().get(0).addresses());
        assertEquals(Optional.empty(), answer.value().interfaces().get(0).vrf());
        assertEquals(3, answer.unreadableLines());
    }

    private static final String XR_LEGEND = """
            Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
                   D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
                   N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2
                   ia - IS-IS inter area, su - IS-IS summary null, * - candidate default
                   M - mobile route, r - RPL, t - Traffic Engineering, (!) - FRR Backup path
            """;

    private static final String XR_ROUTES = DATE + XR_LEGEND + """

            Gateway of last resort is 192.0.2.254 to network 0.0.0.0

            D*EX 0.0.0.0/0 [170/2816] via 192.0.2.254, 1d02h, TenGigE0/0/0/1
                           [170/2816] via 192.0.2.253, 1d02h, TenGigE0/0/0/2
            D EX 198.51.100.0/24 [170/3072] via 192.0.2.254, 00:01:02, Bundle-Ether10
            [170/3072] via 192.0.2.253, 00:01:02, Bundle-Ether11 (!)
            B    203.0.113.0/24 [200/0] via 192.0.2.9, 3w4d, Null0
            B    198.51.100.128/25 [20/0] via 192.0.2.10 (nexthop in vrf CUST-ROMEO-01), 3w4d
            S    192.0.2.64/26 [1/0] via 192.0.2.254, 3w4d, TenGigE0/0/0/1
            C    192.0.2.128/25 is directly connected, 3w4d, TenGigE0/0/0/3
                                is directly connected, 3w4d, TenGigE0/0/0/4
            L    192.0.2.129/32 is directly connected, 3w4d, TenGigE0/0/0/3
            """;

    @Test
    void xrRoutesWithMultipathDiscardOtherTableNextHopAndCandidateDefault() {
        var answer = RouterRouteParser.parse(XR_ROUTES);
        assertEquals(Outcome.READ, answer.outcome());
        assertEquals(0, answer.unreadableLines());
        Routes routes = answer.value();
        assertTrue(routes.complete());
        assertEquals(7, routes.routeCount());
        Table table = routes.tables().get(0);
        assertEquals("default", table.name());
        Route first = table.routes().get(0);
        assertEquals("0.0.0.0/0", first.prefix());
        assertEquals(Source.EIGRP, first.source());
        assertTrue(first.candidateDefault());
        assertEquals(2, first.paths().size());
        assertEquals(new Path(NextHopKind.ADDRESS, Optional.of("192.0.2.254"), Optional.empty(),
                Optional.of("TenGigE0/0/0/1"), Optional.of(170L), Optional.of(2816L), false), first.paths().get(0));
        assertTrue(table.routes().get(1).paths().get(1).backup());
        Path discard = table.routes().get(2).paths().get(0);
        assertEquals(NextHopKind.DISCARD, discard.kind());
        assertEquals(Optional.empty(), discard.nextHop());
        Path leaked = table.routes().get(3).paths().get(0);
        assertEquals(Optional.of("CUST-ROMEO-01"), leaked.nextHopVrf());
        assertEquals(Optional.empty(), leaked.outInterface());
        Route connected = table.routes().get(5);
        assertEquals(Source.CONNECTED, connected.source());
        assertEquals(2, connected.paths().size());
        assertEquals(NextHopKind.CONNECTED, connected.paths().get(0).kind());
        assertEquals(Source.LOCAL, table.routes().get(6).source());
    }

    @Test
    void xrSeveralTablesSystemTablesAnEmptyOneAndAWrappedEcho() {
        String echo = "show route vrf all ipv4 unicast \b\b\b\b$pv4 unicast \b\b\b\bshow route vrf all$\n";
        String text = echo + DATE + "\nVRF: **nVSatellite\n\n" + XR_LEGEND + """

                Gateway of last resort is not set

                L    192.0.2.1/32 is directly connected, 3w4d, nVFabric0

                VRF: CUST-ROMEO-01

                % No matching routes found
                --More--\b\b\b\bVRF: CUST-JULIET
                """ + XR_LEGEND + """
                Gateway of last resort is 192.0.2.254 to network 0.0.0.0
                S*   0.0.0.0/0 [1/0] via 192.0.2.254, 3w4d
                """;
        var answer = RouterRouteParser.parse(text);
        assertEquals(0, answer.unreadableLines());
        List<Table> tables = answer.value().tables();
        assertEquals(List.of("**nVSatellite", "CUST-ROMEO-01", "CUST-JULIET"), tables.stream().map(Table::name).toList());
        assertTrue(tables.get(0).system());
        assertTrue(tables.get(1).routes().isEmpty());
        assertTrue(tables.get(1).complete());
        assertEquals(Source.STATIC, tables.get(2).routes().get(0).source());
        assertTrue(answer.value().complete());
        assertEquals(Outcome.EMPTY, RouterRouteParser.parse(DATE + "% No matching routes found\n").outcome());
    }

    private static final String IOS_LEGEND = """
            Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
                   D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
                   + - replicated route, % - next hop override, p - overrides from PfR
                   & - replicated local route overrides by connected
            """;

    private static final String IOS_DEFAULT = IOS_LEGEND + """

            Gateway of last resort is 192.0.2.254 to network 0.0.0.0

            B*    0.0.0.0/0 [20/0] via 192.0.2.254, 1w2d
                  192.0.2.0/24 is variably subnetted, 2 subnets, 2 masks
            C        192.0.2.0/30 is directly connected, GigabitEthernet0/0/0
            L        192.0.2.1/32 is directly connected, GigabitEthernet0/0/0
                  198.51.100.0/28 is subnetted, 3 subnets
            B        198.51.100.16 [20/0] via 192.0.2.2, 1w2d
            [20/0] via 192.0.2.3, 1w2d
            D EX     198.51.100.32
                       [170/3072] via 192.0.2.2, 00:00:05, GigabitEthernet0/0/0
            O        198.51.100.48
                       [110/2] via 192.0.2.2 (CUST-ROMEO-01), 2d03h, BDI10
            m        203.0.113.0/24 [251/0] via 192.0.2.2, 1w2d, Sdwan-system-intf
            S     203.0.113.128/25 [1/0] via 192.0.2.254
            D        203.0.113.64/26 is a summary, 1w2d, Null0
            """;

    @Test
    void iosRoutesWithWrappedLinesAndTheMaskFromTheHeader() {
        var answer = RouterRouteParser.parse(IOS_DEFAULT);
        assertEquals(0, answer.unreadableLines());
        Routes routes = answer.value();
        assertTrue(routes.complete());
        assertEquals(2, routes.networkHeaders());
        List<Route> read = routes.tables().get(0).routes();
        assertEquals(List.of("0.0.0.0/0", "192.0.2.0/30", "192.0.2.1/32", "198.51.100.16/28", "198.51.100.32/28",
                "198.51.100.48/28", "203.0.113.0/24", "203.0.113.128/25", "203.0.113.64/26"),
                read.stream().map(Route::prefix).toList());
        assertEquals(2, read.get(3).paths().size());
        assertEquals(Optional.of(170L), read.get(4).paths().get(0).preference());
        assertEquals(Optional.of("CUST-ROMEO-01"), read.get(5).paths().get(0).nextHopVrf());
        assertEquals(Source.OTHER, read.get(6).source());
        assertEquals(Optional.of("Sdwan-system-intf"), read.get(6).paths().get(0).outInterface());
        assertEquals(NextHopKind.DISCARD, read.get(8).paths().get(0).kind());
    }

    @Test
    void iosVrfTablesAndTheEqualDefaultTableStoredOnce() {
        String all = IOS_DEFAULT + "\nRouting Table: CUST-ROMEO-01\n" + IOS_LEGEND + "Gateway of last resort is not set\n"
                + "\nRouting Table: 4001\n" + IOS_LEGEND + "Gateway of last resort is not set\n"
                + "C        192.0.2.0/30 is directly connected, Vlan100\n";
        Routes vrfs = RouterRouteParser.parse(all).value();
        assertEquals(List.of("default", "CUST-ROMEO-01", "4001"), vrfs.tables().stream().map(Table::name).toList());
        Routes single = RouterRouteParser.parse(IOS_DEFAULT).value();
        List<Table> merged = single.mergeTables(vrfs);
        assertEquals(3, merged.size());
        assertEquals(single.tables().get(0), merged.get(0));
    }

    @Test
    void aMaskIsNotTakenFromAHeaderThatCannotGiveOne() {
        String text = IOS_LEGEND + """
                Gateway of last resort is not set
                      192.0.2.0/24 is variably subnetted, 2 subnets, 2 masks
                B        192.0.2.64 [20/0] via 192.0.2.2, 1w2d
                [20/0] via 192.0.2.3, 1w2d
                      198.51.100.0/28 is subnetted, 1 subnets
                B        203.0.113.16 [20/0] via 192.0.2.2, 1w2d
                """;
        var answer = RouterRouteParser.parse(text);
        assertEquals(3, answer.unreadableLines());
        assertEquals(0, answer.value().routeCount());
        assertFalse(answer.value().complete());
    }

    @Test
    void aCutAnswerIsNotComplete() {
        String cutInPath = XR_ROUTES.stripTrailing() + "\nO    203.0.113.0/26 [110/2] via 192.0.";
        var cut = RouterRouteParser.parse(cutInPath);
        assertEquals(1, cut.unreadableLines());
        assertFalse(cut.value().complete());
        var dangling = RouterRouteParser.parse(IOS_DEFAULT + "D EX     198.51.100.0/24\n");
        assertEquals(1, dangling.unreadableLines());
        assertEquals(9, dangling.value().routeCount());
        assertFalse(dangling.value().complete());
        var afterHeader = RouterRouteParser.parse(XR_ROUTES + "VRF: CUST-ROMEO-01\n" + XR_LEGEND);
        assertFalse(afterHeader.value().complete());
        assertEquals(Outcome.NOT_READABLE, RouterRouteParser.parse(DATE + XR_LEGEND).outcome());
    }

    @Test
    void upToOnePercentOfUnreadableLinesIsStillComplete() {
        StringBuilder text = new StringBuilder("Gateway of last resort is not set\n");
        for (int i = 0; i < 198; i++) {
            text.append("B    10.1.").append(i).append(".0/24 [20/0] via 192.0.2.1, 1w2d\n");
        }
        String tail = "C    192.0.2.0/24 is directly connected, 1w2d, Loopback0\n";
        assertTrue(RouterRouteParser.parse(text + "what is this\n" + tail).value().complete());
        assertFalse(RouterRouteParser.parse(text + "what\nis\nthis\n" + tail).value().complete());
    }

    @Test
    void theSizeRowsKeepTheTrialCounters() {
        String xr = DATE + """
                Route Source                     Routes     Backup     Deleted     Memory(bytes)
                connected                        4          1          0           1200
                Total                            18         1          0           4500
                """;
        assertEquals(18L, RouterSizeCounts.answer(Row.XR6, xr).value().routes());
        assertEquals(1L, RouterSizeCounts.answer(Row.XR7, xr).value().tables());
        assertEquals(Outcome.NOT_READABLE, RouterSizeCounts.answer(Row.IO5, "something else").outcome());
    }

    private static final String HSRP_HEADERS = """
            IPv4 Groups:
                                     P indicates configured to preempt.
                                     |
            Interface      Grp  Pri P State   Active addr     Standby addr   Group addr
            """;

    @Test
    void hsrpHeadersOnlyIsAnEmptyAnswer() {
        String text = DATE + HSRP_HEADERS + "\n" + HSRP_HEADERS.replace("IPv4", "IPv6");
        var answer = RouterGatewayParsers.hsrp(text);
        assertEquals(Outcome.EMPTY, answer.outcome());
        assertEquals(8, answer.readLines());
        assertEquals(Outcome.EMPTY, RouterGatewayParsers.hsrp("").outcome());
    }

    @Test
    void hsrpRowsInTheDocumentedLayoutOfBothKinds() {
        String xr = DATE + HSRP_HEADERS
                + "Gi0/0/0/1      1    100 P Active  local           192.0.2.3       192.0.2.1\n"
                + "Gi0/0/0/2      2    100   Resting unknown         unknown         unknown\n"
                + "Gi0/0/0/3 and something else\n";
        var answer = RouterGatewayParsers.hsrp(xr);
        assertEquals(1, answer.unreadableLines());
        Group first = answer.value().groups().get(0);
        assertEquals("Gi0/0/0/1", first.interfaceName());
        assertEquals(1, first.group());
        assertEquals(Optional.of(RouterGatewayParsers.State.ACTIVE), first.state());
        assertEquals(Optional.of("192.0.2.1"), first.virtualAddress());
        assertEquals(Optional.empty(), answer.value().groups().get(1).state());
        assertEquals(Optional.empty(), answer.value().groups().get(1).virtualAddress());
        String ios = """
                Interface   Grp Prio P State    Active addr     Standby addr    Group addr
                Et0         0   120    Init     192.0.2.1       unknown         192.0.2.12
                """;
        assertEquals(Optional.of(RouterGatewayParsers.State.INITIAL),
                RouterGatewayParsers.hsrp(ios).value().groups().get(0).state());
    }

    @Test
    void iosVrrpInTheDocumentedLayout() {
        String header = "  Interface          Grp  A-F Pri  Time Own Pre State   Master addr/Group addr\n";
        assertEquals(Outcome.EMPTY, RouterGatewayParsers.vrrp(header).outcome());
        var answer = RouterGatewayParsers.vrrp(header
                + "  Et1/0              1 IPv4 150     0  N   Y  MASTER  192.0.2.1(local) 192.0.2.10\n"
                + "  Et1/0              1 IPv6 100     0  N   Y  INIT    AF-UNDEFINED no address\n"
                + "  Et1/0              2 IPv4 100     0  N      BACKUP  192.0.2.2 192.0.2.11\n");
        assertEquals(0, answer.unreadableLines());
        List<Group> groups = answer.value().groups();
        assertEquals(Optional.of(RouterGatewayParsers.State.MASTER), groups.get(0).state());
        assertEquals(Optional.of("192.0.2.10"), groups.get(0).virtualAddress());
        assertTrue(groups.get(1).ipv6());
        assertEquals(Optional.empty(), groups.get(1).virtualAddress());
        assertEquals(Optional.of(RouterGatewayParsers.State.BACKUP), groups.get(2).state());
        assertEquals(Outcome.NOT_READABLE, RouterGatewayParsers.vrrp("Et1/0 1 100 3609 Y Master 192.0.2.3").outcome());
    }

    @Test
    void theSoftwareLineNamesTheKindAndNeitherOrBothNameNone() {
        assertEquals(java.util.Optional.of(RouterKind.IOS_XR),
                RouterIdentityParsers.namedKind("Cisco IOS XR Software, Version 7.3.2[Default]"));
        assertEquals(java.util.Optional.of(RouterKind.IOS),
                RouterIdentityParsers.namedKind("Cisco IOS XE Software, Version 17.03.04a"));
        assertEquals(java.util.Optional.of(RouterKind.IOS),
                RouterIdentityParsers.namedKind("Cisco IOS Software, Synthetic, Version 15.9(3)M, RELEASE"));
        assertEquals(java.util.Optional.empty(), RouterIdentityParsers.namedKind("Synthetic answer"));
        assertEquals(java.util.Optional.empty(), RouterIdentityParsers.namedKind(
                "Cisco IOS XR Software, Version 7.3.2\nCisco IOS XE Software, Version 17.03.04a"));
    }
}
