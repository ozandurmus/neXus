package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.List;

/** The address space that is never an internet address. The documentation ranges are not in it: they stand for public ones. */
final class Networks {

    static final Intervals NOT_ROUTABLE = Intervals.union(Intervals.ADDRESS_MAX, List.of(net("0.0.0.0/8"), net("10.0.0.0/8"),
            net("100.64.0.0/10"), net("127.0.0.0/8"), net("169.254.0.0/16"), net("172.16.0.0/12"), net("192.168.0.0/16"),
            net("224.0.0.0/4"), net("240.0.0.0/4")));

    private Networks() {
    }

    private static Intervals net(String cidr) {
        return Intervals.network(cidr).orElseThrow();
    }
}
