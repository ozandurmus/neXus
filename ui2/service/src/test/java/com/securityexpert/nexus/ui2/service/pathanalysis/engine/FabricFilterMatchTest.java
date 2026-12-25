package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Match.MAYBE;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Match.NO;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Match.YES;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Hit;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Match;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Packet;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Ports;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.EntryFlags;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.FilterEntry;

/** Filter entry match (ACI-contracts amendment 2026-12-25 §5.10, lane L1). */
class FabricFilterMatchTest {

    private static final EntryFlags PLAIN = new EntryFlags(Set.of("unspecified"), "no", "no", "unspecified", "unspecified");
    private static final Packet TCP_443 = new Packet("tcp", null, 443, true);

    private static FilterEntry entry(String ether, String protocol, String sourceFrom, String sourceTo, String from,
            String to) {
        return new FilterEntry(ether, protocol, sourceFrom, sourceTo, from, to, PLAIN);
    }

    private static FilterEntry tcp(String from, String to) {
        return entry("ip", "6", "unspecified", "unspecified", from, to);
    }

    private static Match match(FilterEntry entry, Packet packet) {
        return FabricFilterMatch.entry(entry, packet, false, false).match();
    }

    @Test
    void etherType() {
        for (String ether : List.of("unspecified", "ip", "ipv4")) {
            assertEquals(YES, match(entry(ether, "6", "unspecified", "unspecified", "443", "443"), TCP_443), ether);
        }
        assertEquals(NO, match(entry("arp", "unspecified", "unspecified", "unspecified", "unspecified",
                "unspecified"), TCP_443));
        assertEquals(MAYBE, match(entry("UNKNOWN", "6", "unspecified", "unspecified", "443", "443"), TCP_443));
    }

    @Test
    void protocol() {
        assertEquals(YES, match(entry("ip", "unspecified", "unspecified", "unspecified", "unspecified", "unspecified"),
                TCP_443));
        assertEquals(YES, match(tcp("443", "443"), TCP_443));
        assertEquals(NO, match(entry("ip", "17", "unspecified", "unspecified", "443", "443"), TCP_443));
        assertEquals(MAYBE, match(entry("ip", "UNKNOWN", "unspecified", "unspecified", "443", "443"), TCP_443));
    }

    @Test
    void destinationPortAtBothRangeEndsAndOutside() {
        for (int port : new int[] {1000, 2000}) {
            assertEquals(YES, match(tcp("1000", "2000"), new Packet("tcp", null, port, true)));
        }
        for (int port : new int[] {999, 2001}) {
            assertEquals(NO, match(tcp("1000", "2000"), new Packet("tcp", null, port, true)));
        }
    }

    @Test
    void oneEndOpenOrNotANumberIsMaybe() {
        assertEquals(MAYBE, match(tcp("443", "unspecified"), TCP_443));
        assertEquals(MAYBE, match(tcp("unspecified", "443"), TCP_443));
        assertEquals(MAYBE, match(tcp("UNKNOWN", "UNKNOWN"), TCP_443));
    }

    @Test
    void aRestrictedSourcePortMatchesFromThosePortsOnly() {
        Hit hit = FabricFilterMatch.entry(entry("ip", "6", "1024", "2048", "443", "443"), TCP_443, false, false);
        assertEquals(new Hit(YES, new Ports(1024, 2048), true), hit);
        assertEquals(NO, match(entry("ip", "6", "53", "53", "443", "443"), new Packet("tcp", 4000, 443, true)));
    }

    @Test
    void swappedPorts() {
        FilterEntry entry = tcp("443", "443");
        Packet reply = new Packet("tcp", 443, null, false);
        // As written the reply reaches client port 443 only; reversed, source port 443 reaches any client port.
        assertEquals(new Hit(YES, new Ports(443, 443), true), FabricFilterMatch.entry(entry, reply, false, true));
        assertEquals(new Hit(YES, Ports.ALL, true), FabricFilterMatch.entry(entry, reply, true, true));
        assertEquals(new Hit(YES, new Ports(443, 443), true), FabricFilterMatch.entry(entry, TCP_443, true, true));
    }

    @Test
    void icmpEntry() {
        FilterEntry icmp = entry("ip", "1", "unspecified", "unspecified", "unspecified", "unspecified");
        Packet ping = new Packet("icmp", null, 0, true);
        assertEquals(NO, match(icmp, TCP_443));
        assertEquals(YES, match(icmp, ping));
        assertEquals(MAYBE, match(new FilterEntry("ip", "1", "unspecified", "unspecified", "unspecified",
                "unspecified", new EntryFlags(null, "no", "no", "echo", "unspecified")), ping));
    }

    @Test
    void aFlagNotStoredIsMaybeForTcpAndIcmpOnly() {
        for (String protocol : List.of("tcp", "icmp", "udp")) {
            FilterEntry unstored = new FilterEntry("ip", "unspecified", "unspecified", "unspecified", "unspecified",
                    "unspecified");
            assertEquals("udp".equals(protocol) ? YES : MAYBE, match(unstored, new Packet(protocol, null, 53, true)),
                    protocol);
        }
    }

    @Test
    void tcpRulesStatefulFragmentsAndDscp() {
        assertEquals(NO, match(flagged(Set.of("est"), "no"), TCP_443));
        assertEquals(YES, match(flagged(Set.of("syn"), "no"), TCP_443));
        assertEquals(YES, match(flagged(Set.of("est"), "no"), new Packet("tcp", 443, null, false)));
        FilterEntry stateful = flagged(Set.of("unspecified"), "yes");
        assertEquals(YES, match(stateful, TCP_443)); // consumer to provider: the option does not apply
        assertEquals(NO, FabricFilterMatch.entry(stateful, TCP_443, false, true).match());
        assertEquals(YES, FabricFilterMatch.entry(stateful, new Packet("tcp", 443, null, false), false, true).match());
        assertEquals(MAYBE, match(new FilterEntry("ip", "6", "unspecified", "unspecified", "443", "443",
                new EntryFlags(Set.of("unspecified"), "no", "yes", "unspecified", "unspecified")), TCP_443));
        assertEquals(MAYBE, match(new FilterEntry("ip", "6", "unspecified", "unspecified", "443", "443",
                new EntryFlags(Set.of("unspecified"), "no", "no", "unspecified", "ef")), TCP_443));
    }

    @Test
    void aFilterWithNoEntryIsMaybe() {
        assertEquals(List.of(new Hit(MAYBE, Ports.ALL, true)),
                FabricFilterMatch.filter(List.of(), TCP_443, false, false));
    }

    private static FilterEntry flagged(Set<String> tcpRules, String stateful) {
        return new FilterEntry("ip", "6", "unspecified", "unspecified", "unspecified", "unspecified",
                new EntryFlags(tcpRules, stateful, "no", "unspecified", "unspecified"));
    }
}
