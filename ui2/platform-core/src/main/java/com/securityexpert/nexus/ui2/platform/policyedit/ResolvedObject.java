package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;

/**
 * What one object of a source, destination or service cell holds, as {@link Containment} compares it. It carries no name:
 * an object is what its value is. Whoever read the objects (a stored policy, an object list, a manager read now) makes
 * these. Every factory answers {@link Unknown} for a value it cannot read; nothing is guessed.
 */
public sealed interface ResolvedObject {

    /** The manager's Any: every address or every service. */
    record Any() implements ResolvedObject {
    }

    /** IPv4 addresses, and no others. */
    record Addresses(Intervals ipv4) implements ResolvedObject {
    }

    /** Protocols and ports, and no narrower condition. */
    record Services(PortSet ports) implements ResolvedObject {
    }

    /** A group: what its members hold. A member that is missing is an {@link Unknown}; a group with none is unknown too. */
    record Group(List<ResolvedObject> members) implements ResolvedObject {
        public Group {
            members = List.copyOf(members);
        }
    }

    /** Not readable as addresses or as protocol and port: an access role, a domain, a dynamic object, a missing object. */
    record Unknown() implements ResolvedObject {
    }

    ResolvedObject ANY = new Any();
    ResolvedObject UNKNOWN = new Unknown();

    static ResolvedObject host(String address) {
        return addresses(Intervals.address(address).map(a -> Intervals.of(Intervals.ADDRESS_MAX, a, a)));
    }

    /** {@code a.b.c.d/len}. */
    static ResolvedObject network(String network) {
        return network == null || network.indexOf('/') < 0 ? UNKNOWN : addresses(Intervals.network(network));
    }

    /** Both ends included. */
    static ResolvedObject range(String first, String last) {
        Optional<Long> from = Intervals.address(first), to = Intervals.address(last);
        return from.isPresent() && to.isPresent() && from.get() <= to.get()
                ? new Addresses(Intervals.of(Intervals.ADDRESS_MAX, from.get(), to.get()))
                : UNKNOWN;
    }

    /** {@code port} or {@code first-last}; any other writing of a port is unknown. */
    static ResolvedObject tcp(String ports) {
        return ports(ports, true);
    }

    static ResolvedObject udp(String ports) {
        return ports(ports, false);
    }

    private static ResolvedObject addresses(Optional<Intervals> set) {
        return set.<ResolvedObject>map(Addresses::new).orElse(UNKNOWN);
    }

    private static ResolvedObject ports(String text, boolean tcp) {
        Matcher m = Pattern.compile("([0-9]{1,5})(?:-([0-9]{1,5}))?").matcher(text == null ? "" : text);
        if (!m.matches()) return UNKNOWN;
        int first = Integer.parseInt(m.group(1));
        int last = m.group(2) == null ? first : Integer.parseInt(m.group(2));
        if (first > last || last > Intervals.PORT_MAX) return UNKNOWN;
        return new Services(tcp ? PortSet.tcp(first, last) : PortSet.udp(first, last));
    }
}
