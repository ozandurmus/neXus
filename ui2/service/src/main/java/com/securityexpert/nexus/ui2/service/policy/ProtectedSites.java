package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The networks of the protected sites, as the rule decisions read them ({@link PolicyRuleDecisions}, decision record
 * 2026-12-26). A range is covered only when it lies wholly inside one active IPAM network of a protected site that is
 * smaller than /16; a cell that merely contains such a network is not covered. Location names are environment data: they
 * come from a setting, never from code.
 */
interface ProtectedSites {
    /** SET: protected locations are chosen. NOT_SET: none chosen. UNREADABLE: the choice or the list could not be read. */
    enum State { SET, NOT_SET, UNREADABLE }

    State state();

    /** Whether {@code [start, end]} (IPv4 as numbers, inclusive) lies wholly inside one protected network. */
    boolean covers(long start, long end);

    ProtectedSites NOT_SET = empty(State.NOT_SET);
    ProtectedSites UNREADABLE = empty(State.UNREADABLE);

    /** A network this large or larger (a /16) never counts as protected. */
    long TOO_LARGE = 65_536;

    private static ProtectedSites empty(State state) {
        return new ProtectedSites() {
            @Override public State state() { return state; }
            @Override public boolean covers(long start, long end) { return false; }
        };
    }

    /** The protected networks of IPAM rows: the active rows whose location is one of {@code locations}. */
    static ProtectedSites of(List<IpamNetworkRepository.Network> rows, Collection<String> locations) {
        Set<String> wanted = locations.stream().map(String::strip).filter(name -> !name.isEmpty()).collect(Collectors.toSet());
        if (wanted.isEmpty()) return NOT_SET;
        List<long[]> blocks = new ArrayList<>();
        for (var network : rows) {
            String location = network.row().attributes().location();
            if (!IpamNetworkRepository.ACTIVE.equals(network.state()) || location == null || !wanted.contains(location.strip())) continue;
            try {
                long[] block = PolicyRuleQuery.interval(network.row().block());
                if (block[1] - block[0] + 1 < TOO_LARGE) blocks.add(block);
            } catch (RuntimeException unreadable) {
                // A block that does not read as an IPv4 network protects nothing.
            }
        }
        // CIDR blocks either nest or are disjoint: keeping only the outer ones leaves a sorted, disjoint list.
        blocks.sort(Comparator.<long[]>comparingLong(b -> b[0]).thenComparingLong(b -> -b[1]));
        List<long[]> outer = new ArrayList<>();
        for (long[] block : blocks)
            if (outer.isEmpty() || block[1] > outer.get(outer.size() - 1)[1]) outer.add(block);
        return new ProtectedSites() {
            @Override public State state() { return State.SET; }
            @Override public boolean covers(long start, long end) {
                int low = 0, high = outer.size() - 1;
                while (low <= high) {
                    int middle = (low + high) >>> 1;
                    long[] block = outer.get(middle);
                    if (start < block[0]) high = middle - 1;
                    else if (start > block[1]) low = middle + 1;
                    else return end <= block[1];
                }
                return false;
            }
        };
    }
}
