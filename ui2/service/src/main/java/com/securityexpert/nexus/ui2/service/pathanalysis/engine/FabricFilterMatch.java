package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.EntryFlags;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.FilterEntry;

/**
 * Whether one filter entry takes one IPv4 packet (ACI-contracts amendment 2026-12-25 §5.10, lane L1). Pure. One port of
 * the packet is free (the client's, which a path question does not give): an entry that restricts it matches from, or
 * to, those ports only, and the result says which. Anything that cannot be decided is {@code MAYBE}, never yes or no.
 */
final class FabricFilterMatch {
    private FabricFilterMatch() {
    }

    enum Match { NO, MAYBE, YES }

    /** An inclusive port range. */
    record Ports(int from, int to) {
        static final Ports ALL = new Ports(1, 65535);

        boolean contains(int port) {
            return port >= from && port <= to;
        }
    }

    /**
     * One packet of the asked connection.
     *
     * @param sourcePort      null when it is the free port
     * @param destinationPort null when it is the free port
     * @param first           true for the packet that opens the connection (TCP: no ACK); false for the reply
     */
    record Packet(String protocol, Integer sourcePort, Integer destinationPort, boolean first) {
    }

    /**
     * @param free     the values of the free port the match holds for; all of them unless the entry restricts it
     * @param specific false for an "any" filter (ether type unspecified), which ranks lower (§5.11)
     */
    record Hit(Match match, Ports free, boolean specific) {
    }

    private static final Hit NONE = new Hit(Match.NO, Ports.ALL, true);
    private static final Map<String, String> PROTOCOL_NUMBERS = Map.of("icmp", "1", "tcp", "6", "udp", "17");

    /** The hits of a filter's entries. A filter with no entry read is one "maybe". */
    static List<Hit> filter(List<FilterEntry> entries, Packet packet, boolean swapPorts, boolean providerToConsumer) {
        if (entries.isEmpty()) {
            return List.of(new Hit(Match.MAYBE, Ports.ALL, true));
        }
        List<Hit> hits = new ArrayList<>();
        for (FilterEntry entry : entries) {
            hits.add(entry(entry, packet, swapPorts, providerToConsumer));
        }
        return hits;
    }

    /**
     * @param swapPorts          the reversed rule of a "reverse filter ports" subject: source and destination swapped
     * @param providerToConsumer the rule is for packets from the provider, where "stateful" asks for the ACK flag
     */
    static Hit entry(FilterEntry entry, Packet packet, boolean swapPorts, boolean providerToConsumer) {
        Match ether = ether(entry.etherType());
        Match protocol = protocol(entry.protocol(), packet.protocol());
        if (ether == Match.NO || protocol == Match.NO) {
            return NONE;
        }
        Match match = weaker(ether, protocol);
        Ports free = Ports.ALL;
        String sourceFrom = swapPorts ? entry.destinationFrom() : entry.sourceFrom();
        String sourceTo = swapPorts ? entry.destinationTo() : entry.sourceTo();
        String destinationFrom = swapPorts ? entry.sourceFrom() : entry.destinationFrom();
        String destinationTo = swapPorts ? entry.sourceTo() : entry.destinationTo();
        boolean ported = "tcp".equals(packet.protocol()) || "udp".equals(packet.protocol());
        for (PortSide side : List.of(new PortSide(sourceFrom, sourceTo, packet.sourcePort()),
                new PortSide(destinationFrom, destinationTo, packet.destinationPort()))) {
            if ("unspecified".equals(side.from()) && "unspecified".equals(side.to())) {
                continue;
            }
            Ports range = ported ? range(side.from(), side.to()) : null;
            if (range == null) {
                match = Match.MAYBE; // one end open, not a number, or ports on a protocol that has none
            } else if (side.port() != null) {
                if (!range.contains(side.port())) {
                    return NONE;
                }
            } else {
                free = range;
            }
        }
        match = weaker(match, flags(entry.flags(), packet, providerToConsumer));
        return match == Match.NO ? NONE : new Hit(match, free, !"unspecified".equals(entry.etherType()));
    }

    private record PortSide(String from, String to, Integer port) {
    }

    private static Match weaker(Match a, Match b) {
        return a.compareTo(b) <= 0 ? a : b;
    }

    private static Match ether(String ether) {
        if (ether == null || "UNKNOWN".equals(ether)) {
            return Match.MAYBE;
        }
        return Set.of("unspecified", "ip", "ipv4").contains(ether) ? Match.YES : Match.NO;
    }

    private static Match protocol(String entry, String asked) {
        if ("unspecified".equals(entry)) {
            return Match.YES;
        }
        String number = PROTOCOL_NUMBERS.get(asked);
        if (entry == null || number == null || !entry.matches("[0-9]{1,3}")) {
            return Match.MAYBE;
        }
        return entry.equals(number) ? Match.YES : Match.NO;
    }

    /** Null when the two words are not a closed range of ports. */
    private static Ports range(String from, String to) {
        if (from == null || to == null || !from.matches("[0-9]{1,5}") || !to.matches("[0-9]{1,5}")) {
            return null;
        }
        int first = Math.max(Integer.parseInt(from), Ports.ALL.from());
        int last = Math.min(Integer.parseInt(to), Ports.ALL.to());
        return first <= last ? new Ports(first, last) : null;
    }

    /** A flag that is not stored makes a TCP or ICMP match "maybe"; for UDP only a stored restriction does. */
    private static Match flags(EntryFlags flags, Packet packet, boolean providerToConsumer) {
        boolean tcp = "tcp".equals(packet.protocol());
        boolean icmp = "icmp".equals(packet.protocol());
        boolean needed = tcp || icmp;
        Match match = weaker(plain(flags.applyToFragments(), "no", needed), plain(flags.dscp(), "unspecified", needed));
        if (icmp) {
            return weaker(match, plain(flags.icmpv4Type(), "unspecified", true));
        }
        if (!tcp) {
            return match;
        }
        return weaker(match, weaker(tcpRules(flags.tcpRules(), packet.first()),
                stateful(flags.stateful(), packet.first(), providerToConsumer)));
    }

    private static Match plain(String value, String unrestricted, boolean needed) {
        if (value == null) {
            return needed ? Match.MAYBE : Match.YES;
        }
        return value.equals(unrestricted) ? Match.YES : Match.MAYBE;
    }

    private static Match tcpRules(Set<String> rules, boolean first) {
        if (rules == null || rules.isEmpty()) {
            return Match.MAYBE;
        }
        if (rules.contains("unspecified")) {
            return Match.YES;
        }
        if (first) {
            if (rules.contains("syn")) {
                return Match.YES;
            }
            return Set.of("est", "ack", "rst", "fin").containsAll(rules) ? Match.NO : Match.MAYBE;
        }
        return rules.contains("ack") || rules.contains("est") ? Match.YES : Match.MAYBE; // the reply carries ACK
    }

    private static Match stateful(String stateful, boolean first, boolean providerToConsumer) {
        if (stateful == null) {
            return Match.MAYBE;
        }
        if (!providerToConsumer || !first || "no".equals(stateful)) {
            return Match.YES;
        }
        return "yes".equals(stateful) ? Match.NO : Match.MAYBE;
    }
}
