package com.securityexpert.nexus.ui2.service.ipam;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Target;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfKey;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;

/**
 * Which firewall stands in front of an address or range, from the data center network table (PO 2026-12-24): the longest
 * matching network gives the row, the mapping of its VRF and tenant gives the policy or "switch, no firewall".
 *
 * <p>The two sites are answered apart. The network of a row takes the first target of its key; its second-site network takes
 * the second target and never the first one. When a second-site network is also the network of a row, that row's own key
 * decides, and a second target that differs from it is a conflict. Rows that list the same network and do not agree are a
 * conflict, never one of them: different VRFs, or targets that differ. Pure: the rows and the mapping are given, nothing is
 * read and nothing is guessed from a name.</p>
 */
public final class DcNetworkLookup {

    static final int MAX_MATCHES = 20;

    public enum Status {
        /** The key is mapped to a firewall policy. */
        POLICY,
        /** The key is mapped to "switch, no firewall". */
        SWITCH_NO_FIREWALL,
        /** The matching network's VRF and tenant have no mapping, or its row names no VRF. */
        VRF_NOT_MAPPED,
        /** The matching network is a second-site network and its key has no second target. */
        VRF_NOT_MAPPED_SECOND_SITE,
        /** No network of the table holds the whole address or range. */
        NOT_IN_TABLE,
        /** The rows that list the same network do not agree. */
        CONFLICT,
        /** Parts of the range belong to different VRFs, or are not answered the same. */
        RANGE_SPANS_VRFS
    }

    /** Which target answered: the one for the network of a row, the one for its second-site network, or (a range) both. */
    public enum Site {
        FIRST, SECOND, BOTH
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
     * @param site whose target answered; null for {@link Status#NOT_IN_TABLE}, {@link Status#CONFLICT} and
     *        {@link Status#RANGE_SPANS_VRFS}
     * @param partlyInTable {@link Status#NOT_IN_TABLE} although part of the range is listed
     */
    public record Resolution(Status status, Range range, List<Match> matches, int moreMatches, List<String> vrfs,
            String policyId, Site site, boolean partlyInTable) {
    }

    private record Decision(Target target, String policyId) {
    }

    /**
     * What one network of the table answers. {@code decision} is null when not mapped or in conflict; {@code vrf} is the VRF
     * of the rows that decide ("" for none).
     */
    private record Verdict(boolean conflict, Decision decision, boolean secondSite, String vrf) {
    }

    /** One network of the table with every row that lists it, at either site. */
    private static final class Node {
        private final long start;
        private final long end;
        private final List<Match> matches = new ArrayList<>();

        private Node(Range range) {
            this.start = range.from();
            this.end = range.to();
        }
    }

    /** By first address, then the wider block first: blocks either nest or are apart. */
    private final Map<String, Node> byNetwork = new LinkedHashMap<>();
    private final List<Node> ordered;
    private final Map<VrfKey, VrfMapping> mapping = new LinkedHashMap<>();

    public DcNetworkLookup(List<Row> rows, List<VrfMapping> mappings) {
        TreeMap<Long, TreeMap<Long, Node>> sorted = new TreeMap<>();
        for (Row row : rows) {
            add(sorted, row, false);
            if (row.secondSiteNetwork() != null) {
                add(sorted, row, true);
            }
        }
        this.ordered = sorted.values().stream().flatMap(sameStart -> sameStart.descendingMap().values().stream()).toList();
        mappings.forEach(entry -> mapping.put(entry.key(), entry));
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
    }

    /** The networks whose rows do not agree. */
    public Set<String> conflictNetworks() {
        Set<String> out = new LinkedHashSet<>();
        byNetwork.forEach((network, node) -> {
            if (verdict(node).conflict()) {
                out.add(network);
            }
        });
        return out;
    }

    /** What a network of the table answers by itself; {@code network} is one a row lists, at either site. */
    public Status statusOf(String network) {
        Verdict verdict = verdict(byNetwork.get(network));
        return verdict.conflict() ? Status.CONFLICT : status(verdict.decision(), verdict.secondSite());
    }

    private static Status status(Decision decision, boolean secondSite) {
        if (decision == null) {
            return secondSite ? Status.VRF_NOT_MAPPED_SECOND_SITE : Status.VRF_NOT_MAPPED;
        }
        return decision.target() == Target.SWITCH ? Status.SWITCH_NO_FIREWALL : Status.POLICY;
    }

    private static String vrf(Row row) {
        return row.vrf() == null ? "" : row.vrf();
    }

    /** The target the row's key has for this site, or null. */
    private Decision decision(Match match) {
        Row row = match.row();
        VrfMapping entry = row.vrf() == null ? null : mapping.get(new VrfKey(row.vrf(), row.tenant()));
        if (entry == null) {
            return null;
        }
        if (!match.secondSite()) {
            return new Decision(entry.target(), entry.policyId());
        }
        return entry.secondTarget() == null ? null : new Decision(entry.secondTarget(), entry.secondPolicyId());
    }

    /** The rows that list the network as their own decide; only without one do the second-site rows. */
    private Verdict verdict(Node node) {
        List<Match> own = node.matches.stream().filter(match -> !match.secondSite()).toList();
        boolean secondSite = own.isEmpty();
        List<Match> deciding = secondSite ? node.matches : own;
        String vrf = vrf(deciding.get(0).row());
        if (deciding.stream().anyMatch(match -> !vrf(match.row()).equals(vrf))) {
            return new Verdict(true, null, secondSite, vrf);
        }
        Set<Decision> targets = new LinkedHashSet<>();
        boolean unmapped = false;
        for (Match match : deciding) {
            Decision decision = decision(match);
            if (decision == null) {
                unmapped = true;
            } else {
                targets.add(decision);
            }
        }
        // A second target for the same network only has a say against a mapped own key: it never stands in for one.
        if (!secondSite && !targets.isEmpty()) {
            node.matches.stream().filter(Match::secondSite).map(this::decision).filter(Objects::nonNull).forEach(targets::add);
        }
        if (targets.size() > 1) {
            return new Verdict(true, null, secondSite, vrf);
        }
        return new Verdict(false, unmapped ? null : targets.iterator().next(), secondSite, vrf);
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
        matches.forEach(match -> vrfs.add(vrf(match.row())));
        List<Verdict> verdicts = owners.stream().map(this::verdict).toList();
        Status status;
        String policyId = null;
        Site site = null;
        if (gap || owners.isEmpty()) {
            status = Status.NOT_IN_TABLE;
        } else if (verdicts.stream().anyMatch(Verdict::conflict)) {
            status = Status.CONFLICT;
        } else if (verdicts.stream().map(Verdict::vrf).distinct().count() > 1
                || verdicts.stream().map(Verdict::decision).distinct().count() > 1) {
            status = Status.RANGE_SPANS_VRFS;
        } else {
            Decision decision = verdicts.get(0).decision();
            boolean first = verdicts.stream().anyMatch(verdict -> !verdict.secondSite());
            boolean second = verdicts.stream().anyMatch(Verdict::secondSite);
            site = first && second ? Site.BOTH : first ? Site.FIRST : Site.SECOND;
            status = status(decision, !first);
            policyId = decision == null ? null : decision.policyId();
        }
        int shown = Math.min(matches.size(), MAX_MATCHES);
        return new Resolution(status, range, List.copyOf(matches.subList(0, shown)), matches.size() - shown,
                vrfs.stream().filter(vrf -> !vrf.isEmpty()).toList(), policyId, site,
                status == Status.NOT_IN_TABLE && !owners.isEmpty());
    }
}
