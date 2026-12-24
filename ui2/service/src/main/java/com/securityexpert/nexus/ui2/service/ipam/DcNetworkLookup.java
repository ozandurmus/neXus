package com.securityexpert.nexus.ui2.service.ipam;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Target;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;

/**
 * Which firewall stands in front of an address or range, from the data center network table (PO 2026-12-24): the longest
 * matching network gives the VRF, the VRF mapping gives the policy or "switch, no firewall". The second-site network of a
 * row is a network of the same VRF. Networks that are the same but name different VRFs are a conflict, never one of them.
 * Pure: the rows and the mapping are given, nothing is read and nothing is guessed from a name.
 */
public final class DcNetworkLookup {

    static final int MAX_MATCHES = 20;

    public enum Status {
        /** The VRF is mapped to a firewall policy. */
        POLICY,
        /** The VRF is mapped to "switch, no firewall". */
        SWITCH_NO_FIREWALL,
        /** The matching network's VRF has no mapping, or its row names no VRF. */
        VRF_NOT_MAPPED,
        /** No network of the table holds the whole address or range. */
        NOT_IN_TABLE,
        /** The same network is listed with different VRFs. */
        CONFLICT,
        /** Parts of the range belong to different VRFs. */
        RANGE_SPANS_VRFS
    }

    /** First and last address of what was asked, as unsigned 32-bit numbers. */
    public record Range(long from, long to) {

        /** {@code a.b.c.d}, {@code a.b.c.d/24} (the whole block) or {@code a.b.c.d-e.f.g.h}; null when unreadable. */
        public static Range parse(String text) {
            if (text == null || text.length() > 64) {
                return null;
            }
            String value = text.strip();
            try {
                int dash = value.indexOf('-');
                if (dash >= 0) {
                    long from = address(value.substring(0, dash));
                    long to = address(value.substring(dash + 1));
                    return from <= to ? new Range(from, to) : null;
                }
                int slash = value.indexOf('/');
                if (slash < 0) {
                    long one = address(value);
                    return new Range(one, one);
                }
                return block(address(value.substring(0, slash)), IpamCsv.prefix(value.substring(slash + 1).strip()));
            } catch (IpamCsv.Refused unreadable) {
                return null;
            }
        }

        private static long address(String text) {
            return IpamCsv.ipv4(text.strip(), "ADDRESS");
        }

        private static Range block(long address, int prefix) {
            long size = 1L << (32 - prefix);
            long first = address - address % size;
            return new Range(first, first + size - 1);
        }

        static String text(long address) {
            return (address >>> 24) + "." + ((address >>> 16) & 255) + "." + ((address >>> 8) & 255) + "." + (address & 255);
        }
    }

    /** A row of the table that answered; {@code secondSite}: its second-site network is the one that matched. */
    public record Match(Row row, boolean secondSite) {
        public String network() {
            return secondSite ? row.secondSiteNetwork() : row.network();
        }
    }

    /**
     * @param matches the rows that answered, at most {@link #MAX_MATCHES}
     * @param moreMatches rows that answered beside them
     * @param vrfs the VRFs of the answering rows, in order
     * @param policyId set for {@link Status#POLICY} only
     * @param partlyInTable {@link Status#NOT_IN_TABLE} although part of the range is listed
     */
    public record Resolution(Status status, Range range, List<Match> matches, int moreMatches, List<String> vrfs,
            String policyId, boolean partlyInTable) {
    }

    /** One network of the table with every row that lists it, at either site. */
    private static final class Node {
        private final long start;
        private final long end;
        private final List<Match> matches = new ArrayList<>();
        /** "" stands for a row that names no VRF. */
        private final Set<String> vrfs = new TreeSet<>();

        private Node(Range range) {
            this.start = range.from();
            this.end = range.to();
        }
    }

    /** By first address, then the wider block first: blocks either nest or are apart. */
    private final Map<String, Node> byNetwork = new LinkedHashMap<>();
    private final List<Node> ordered;
    private final Map<String, VrfMapping> mapping = new LinkedHashMap<>();

    public DcNetworkLookup(List<Row> rows, List<VrfMapping> mappings) {
        TreeMap<Long, TreeMap<Long, Node>> sorted = new TreeMap<>();
        for (Row row : rows) {
            add(sorted, row, false);
            if (row.secondSiteNetwork() != null) {
                add(sorted, row, true);
            }
        }
        this.ordered = sorted.values().stream().flatMap(sameStart -> sameStart.descendingMap().values().stream()).toList();
        mappings.forEach(entry -> mapping.put(entry.vrf(), entry));
    }

    private void add(TreeMap<Long, TreeMap<Long, Node>> sorted, Row row, boolean secondSite) {
        String network = secondSite ? row.secondSiteNetwork() : row.network();
        Range range = Range.parse(network);
        if (range == null) {
            throw new IllegalStateException("a stored network is not readable");
        }
        Node node = byNetwork.computeIfAbsent(network, key -> {
            Node created = new Node(range);
            sorted.computeIfAbsent(range.from(), start -> new TreeMap<>()).put(range.to(), created);
            return created;
        });
        node.matches.add(new Match(row, secondSite));
        node.vrfs.add(row.vrf() == null ? "" : row.vrf());
    }

    /** The networks listed with more than one VRF. */
    public Set<String> conflictNetworks() {
        Set<String> out = new LinkedHashSet<>();
        byNetwork.forEach((network, node) -> {
            if (node.vrfs.size() > 1) {
                out.add(network);
            }
        });
        return out;
    }

    public Resolution resolve(Range range) {
        Set<Node> owners = new LinkedHashSet<>();
        boolean gap = false;
        // Sweep the range once; the innermost open block owns each part of it.
        Deque<Node> open = new ArrayDeque<>();
        long cursor = range.from();
        for (Node node : ordered) {
            if (node.start > range.to() || node.end < range.from()) {
                continue;
            }
            while (!open.isEmpty() && open.peek().end < node.start) {
                Node done = open.pop();
                if (cursor <= done.end) {
                    owners.add(done);
                    cursor = done.end + 1;
                }
            }
            if (node.start > cursor) {
                if (open.isEmpty()) {
                    gap = true;
                } else {
                    owners.add(open.peek());
                }
                cursor = node.start;
            }
            open.push(node);
        }
        while (!open.isEmpty()) {
            Node done = open.pop();
            long last = Math.min(done.end, range.to());
            if (cursor <= last) {
                owners.add(done);
                cursor = last + 1;
            }
        }
        gap |= cursor <= range.to();
        return answer(range, owners, gap);
    }

    private Resolution answer(Range range, Set<Node> owners, boolean gap) {
        List<Match> matches = owners.stream().flatMap(node -> node.matches.stream()).toList();
        Set<String> vrfs = new TreeSet<>();
        owners.forEach(node -> vrfs.addAll(node.vrfs));
        Status status;
        String policyId = null;
        if (gap || owners.isEmpty()) {
            status = Status.NOT_IN_TABLE;
        } else if (owners.stream().anyMatch(node -> node.vrfs.size() > 1)) {
            status = Status.CONFLICT;
        } else if (vrfs.size() > 1) {
            status = Status.RANGE_SPANS_VRFS;
        } else {
            VrfMapping entry = mapping.get(vrfs.iterator().next());
            if (entry == null) {
                status = Status.VRF_NOT_MAPPED;
            } else if (entry.target() == Target.SWITCH) {
                status = Status.SWITCH_NO_FIREWALL;
            } else {
                status = Status.POLICY;
                policyId = entry.policyId();
            }
        }
        int shown = Math.min(matches.size(), MAX_MATCHES);
        return new Resolution(status, range, List.copyOf(matches.subList(0, shown)), matches.size() - shown,
                vrfs.stream().filter(vrf -> !vrf.isEmpty()).toList(), policyId, status == Status.NOT_IN_TABLE && !owners.isEmpty());
    }
}
