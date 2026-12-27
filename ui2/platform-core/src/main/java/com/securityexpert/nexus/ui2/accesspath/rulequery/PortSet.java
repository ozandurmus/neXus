package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.ArrayList;
import java.util.List;

/**
 * What a service side opens: TCP ports, UDP ports, other IP protocols and ICMP. A rule that only opens ICMP opens no port
 * ({@link #opensNothing}).
 */
public record PortSet(Intervals tcp, Intervals udp, boolean other, boolean icmp) {

    public static final PortSet NONE = new PortSet(Intervals.none(Intervals.PORT_MAX), Intervals.none(Intervals.PORT_MAX), false, false);
    public static final PortSet ALL = new PortSet(Intervals.all(Intervals.PORT_MAX), Intervals.all(Intervals.PORT_MAX), true, true);
    public static final PortSet ICMP = new PortSet(NONE.tcp, NONE.udp, false, true);
    public static final PortSet OTHER_PROTOCOL = new PortSet(NONE.tcp, NONE.udp, true, false);

    public static PortSet tcp(long first, long last) {
        return new PortSet(Intervals.of(Intervals.PORT_MAX, first, last), NONE.udp, false, false);
    }

    public static PortSet udp(long first, long last) {
        return new PortSet(NONE.tcp, Intervals.of(Intervals.PORT_MAX, first, last), false, false);
    }

    public PortSet union(PortSet o) {
        return new PortSet(tcp.union(o.tcp), udp.union(o.udp), other || o.other, icmp || o.icmp);
    }

    public PortSet complement() {
        return new PortSet(tcp.complement(), udp.complement(), !other, !icmp);
    }

    public PortSet intersect(PortSet o) {
        return new PortSet(tcp.intersect(o.tcp), udp.intersect(o.udp), other && o.other, icmp && o.icmp);
    }

    public boolean covers(PortSet o) {
        return tcp.covers(o.tcp) && udp.covers(o.udp) && (other || !o.other) && (icmp || !o.icmp);
    }

    public boolean isFull() {
        return tcp.isFull() && udp.isFull() && other && icmp;
    }

    /** No port and no other protocol: nothing, or ICMP only. */
    public boolean opensNothing() {
        return tcp.isEmpty() && udp.isEmpty() && !other;
    }

    boolean sharesPort(PortSet o) {
        return tcp.intersects(o.tcp) || udp.intersects(o.udp);
    }

    private static final PortSet WEB = new PortSet(
            Intervals.of(Intervals.PORT_MAX, 80, 80).union(Intervals.of(Intervals.PORT_MAX, 8080, 8080)),
            NONE.udp, false, true);

    /** True when something besides TCP 80, TCP 8080 and ICMP is opened (PO 2026-12-23). */
    boolean opensNonWeb() {
        return !WEB.covers(this);
    }

    /** For example {@code [tcp/443, tcp/8000-8100, udp/53]}; {@code [any]} for everything. */
    public List<String> texts() {
        if (tcp.isFull() && udp.isFull()) return List.of("any");
        List<String> out = new ArrayList<>();
        add(out, "tcp", tcp);
        add(out, "udp", udp);
        if (other) out.add("other IP protocol");
        return out;
    }

    private static void add(List<String> out, String protocol, Intervals ports) {
        for (long[] range : ports.ranges()) {
            out.add(protocol + "/" + range[0] + (range[1] == range[0] ? "" : "-" + range[1]));
        }
    }
}
