package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * The second source of a Check Point cluster object's address bound (A0 amendment section G1): where the management lists
 * no complete address set, the object's main address and what its members' latest inventory runs hold. Only when at least
 * two members report the main address as a cluster virtual address, all of their runs are fresh and complete, and they list
 * the same virtual addresses; anything else gives no bound. The bound is an upper bound only: it may show that a rule does
 * not meet a piece of traffic, never that it matches, covers or shadows. The stored snapshot is not changed. The runs are
 * read once, when the first object needs them; one instance serves one analysis, from any of its threads.
 */
public final class ClusterMemberBounds {

    /** The age bound the policy inventory uses for its gateway addresses ({@code CheckPointPolicyMapper}). */
    public static final Duration MAX_AGE = Duration.ofHours(48);

    /** The addresses the object matches at most, and the day of the oldest run they were read from. */
    public record Bound(List<String> addresses, LocalDate readOn) {
        public Bound {
            addresses = List.copyOf(addresses);
        }
    }

    private final Supplier<List<ClusterMemberRun>> read;
    private final Instant notBefore;
    private List<ClusterMemberRun> runs;
    /** Per main address, computed once: the same cluster object stands in many policies. */
    private final Map<String, Optional<Bound>> known = new ConcurrentHashMap<>();

    public ClusterMemberBounds(Supplier<List<ClusterMemberRun>> read, Instant now) {
        this.read = read;
        this.notBefore = now.minus(MAX_AGE);
    }

    /** No source: every object stays as the policy lists it. */
    public static ClusterMemberBounds none() {
        return new ClusterMemberBounds(List::of, Instant.EPOCH);
    }

    /** Per object id of the snapshot the bound its members give; objects without one are absent. */
    public Map<String, Bound> of(PolicySnapshot snapshot) {
        if (!"CP".equals(snapshot.metadata().vendor())) return Map.of();
        Map<String, Bound> out = new LinkedHashMap<>();
        snapshot.objects().forEach((id, object) -> mainAddress(object)
                .flatMap(main -> known.computeIfAbsent(main, this::bound)).ifPresent(bound -> out.put(id, bound)));
        return out;
    }

    /** The main address of a gateway object without members and without a word on whether its address list is complete. */
    private static Optional<String> mainAddress(PolicySnapshot.PolicyObject object) {
        if (!"gateway".equals(object.type()) || !"RESOLVED".equals(object.status()) || !object.members().isEmpty()
                || object.values().stream().anyMatch(v -> v.startsWith("gateway-addresses: "))) {
            return Optional.empty();
        }
        List<String> main = object.values().stream().filter(v -> v.startsWith("ipv4-address: ")).toList();
        return main.size() == 1 ? Optional.of(main.get(0).substring("ipv4-address: ".length())) : Optional.empty();
    }

    private synchronized List<ClusterMemberRun> runs() {
        if (runs == null) runs = read.get();
        return runs;
    }

    private Optional<Bound> bound(String main) {
        Optional<Long> asked = Intervals.address(main);
        if (asked.isEmpty()) return Optional.empty();
        Set<Long> virtual = null;
        Set<String> addresses = new LinkedHashSet<>();
        addresses.add(main);
        Set<String> members = new LinkedHashSet<>();
        LocalDate oldest = null;
        for (ClusterMemberRun run : runs()) {
            List<ClusterMemberRun.Context> holding = run.contexts().stream()
                    .filter(c -> c.clusterVirtual().stream().anyMatch(a -> asked.equals(host(a)))).toList();
            if (holding.isEmpty()) continue;
            // Two contexts hold the address: which of them is the object cannot be told.
            if (holding.size() > 1 || run.readsNotCollected() || run.collectedAt().isBefore(notBefore)) {
                return Optional.empty();
            }
            Set<Long> own = new LinkedHashSet<>();
            for (String address : holding.get(0).clusterVirtual()) {
                Optional<Long> read = host(address);
                if (read.isEmpty()) return Optional.empty();
                own.add(read.get());
            }
            if (virtual != null && !virtual.equals(own)) return Optional.empty();
            virtual = own;
            for (String address : holding.get(0).all()) {
                if (host(address).isEmpty()) return Optional.empty();
                addresses.add(withoutLength(address));
            }
            members.add(run.deviceId());
            LocalDate day = LocalDate.ofInstant(run.collectedAt(), ZoneOffset.UTC);
            if (oldest == null || day.isBefore(oldest)) oldest = day;
        }
        return members.size() < 2 ? Optional.empty() : Optional.of(new Bound(new ArrayList<>(addresses), oldest));
    }

    private static String withoutLength(String address) {
        int slash = address.indexOf('/');
        return (slash < 0 ? address : address.substring(0, slash)).strip();
    }

    private static Optional<Long> host(String address) {
        return Intervals.address(withoutLength(address));
    }
}
