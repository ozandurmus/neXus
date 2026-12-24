package com.securityexpert.nexus.ui2.worker.accesspath;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;

/**
 * The asked names against the Tufin device list, in this order: the Tufin name itself; an Overwatch policy of that name,
 * through the firewalls bound to it; an Overwatch device or cluster name. An Overwatch firewall is found in Tufin by its
 * exact name, else its cluster's, else its management address. A policy target that is no enrolled device (a virtual system)
 * is found by the one Tufin firewall of its vendor with its exact name, else that name in another case. A name nothing
 * answers gets close names as a suggestion; a close name is never used by itself.
 */
final class TufinTargetResolver {

    static final int SUGGESTIONS = 3;
    static final String TUFIN = "TUFIN";
    static final String POLICY = "POLICY";
    /** Reached through a policy, by the name its installation target carries. */
    static final String POLICY_TARGET_NAME = "POLICY_TARGET_NAME";

    static boolean throughPolicy(String via) {
        return POLICY.equals(via) || POLICY_TARGET_NAME.equals(via);
    }

    /** How a chosen Tufin device was reached. */
    record Reached(String asked, String via) {
    }

    /**
     * One asked name that was not a Tufin name.
     *
     * @param deviceIds  the Tufin devices it stands for; empty: none, the name stays unknown
     * @param bound      for a policy, the firewalls bound to it
     * @param notInTufin of them without a Tufin device, a cluster counted as found when one member is
     * @param byAddress  a device was joined by its management address
     * @param byTargetName the devices found only by the name of a policy target
     */
    record Resolved(String asked, String via, List<String> deviceIds, int bound, int notInTufin, boolean allFirewalls,
            boolean byAddress, Set<String> byTargetName) {
    }

    record Close(String name, String kind) {
    }

    record Suggestion(String asked, List<Close> close) {
    }

    record Resolution(Map<String, TufinDevice> chosen, Map<String, List<Reached>> reached, List<Resolved> resolved,
            List<String> unknown, List<String> repeated, List<Suggestion> suggestions) {
    }

    private record Join(Map<String, TufinDevice> found, int missing, boolean byAddress, Set<String> byTargetName) {
    }

    private TufinTargetResolver() {
    }

    static Resolution resolve(List<String> targets, List<TufinDevice> devices, Set<String> parents, EstateFacts estate) {
        Map<String, TufinDevice> chosen = new LinkedHashMap<>();
        Map<String, List<Reached>> reached = new LinkedHashMap<>();
        List<Resolved> resolved = new ArrayList<>();
        List<String> unknown = new ArrayList<>();
        List<String> repeated = new ArrayList<>();
        List<Suggestion> suggestions = new ArrayList<>();
        List<TufinDevice> firewalls = devices.stream().filter(d -> {
            FirewallContext.Family family = TufinRuleQueryRunner.family(d);
            return family != null && !TufinRuleQueryRunner.holder(d, family, parents);
        }).toList();
        for (String target : targets) {
            List<TufinDevice> found = devices.stream().filter(d -> d.name().equals(target)).toList();
            if (found.isEmpty()) found = devices.stream().filter(d -> d.name().equalsIgnoreCase(target)).toList();
            String via = TUFIN;
            Set<String> byTargetName = Set.of();
            if (found.size() > 1) repeated.add(target);
            if (found.isEmpty()) {
                Resolved gap = null;
                for (EstateFacts.Named named : estate.named(target)) {
                    Join join = join(named.firewalls(), named.targetNames(), firewalls, devices);
                    boolean policy = POLICY.equals(named.via());
                    Resolved answer = new Resolved(target, named.via(), List.copyOf(join.found().keySet()),
                            policy ? named.firewalls().size() + named.targetNames().size() + named.notEnrolled() : 0,
                            policy ? join.missing() + named.notEnrolled() : 0, named.allFirewalls(), join.byAddress(),
                            join.byTargetName());
                    if (join.found().isEmpty()) {
                        if (policy) gap = answer;
                        continue;
                    }
                    found = List.copyOf(join.found().values());
                    via = named.via();
                    byTargetName = join.byTargetName();
                    resolved.add(answer);
                    break;
                }
                if (found.isEmpty()) {
                    unknown.add(target);
                    if (gap != null) resolved.add(gap);
                    List<Close> close = close(target, devices, estate);
                    if (!close.isEmpty()) suggestions.add(new Suggestion(target, close));
                }
            }
            for (TufinDevice device : found) {
                chosen.put(device.id(), device);
                String how = byTargetName.contains(device.id()) ? POLICY_TARGET_NAME : via;
                reached.computeIfAbsent(device.id(), id -> new ArrayList<>()).add(new Reached(target, how));
            }
        }
        return new Resolution(chosen, reached, resolved, unknown, repeated, suggestions);
    }

    private static Join join(List<EstateFacts.Firewall> members, List<EstateFacts.TargetName> targetNames,
            List<TufinDevice> firewalls, List<TufinDevice> devices) {
        Map<String, TufinDevice> found = new LinkedHashMap<>();
        List<String> foundClusters = new ArrayList<>();
        List<EstateFacts.Firewall> missing = new ArrayList<>();
        boolean byAddress = false;
        for (EstateFacts.Firewall member : members) {
            List<TufinDevice> ofFamily = firewalls.stream()
                    .filter(d -> TufinRuleQueryRunner.family(d) == member.family()).toList();
            List<TufinDevice> mine = ofFamily.stream().filter(d -> member.names().contains(d.name())).toList();
            if (mine.isEmpty() && member.cluster() != null) {
                mine = ofFamily.stream().filter(d -> d.name().equals(member.cluster())).toList();
            }
            if (mine.isEmpty() && member.address() != null
                    // Two devices with one address: no match.
                    && devices.stream().filter(d -> member.address().equals(d.address())).count() == 1) {
                mine = ofFamily.stream().filter(d -> member.address().equals(d.address())).toList();
                byAddress |= !mine.isEmpty();
            }
            if (mine.isEmpty()) {
                missing.add(member);
                continue;
            }
            mine.forEach(d -> found.put(d.id(), d));
            if (member.cluster() != null) foundClusters.add(member.cluster());
        }
        int gaps = (int) missing.stream().filter(m -> m.cluster() == null || !foundClusters.contains(m.cluster())).count();
        Set<String> byTargetName = new LinkedHashSet<>();
        for (EstateFacts.TargetName target : targetNames) {
            TufinDevice device = byName(target, firewalls);
            if (device == null) {
                gaps++;
            } else if (found.putIfAbsent(device.id(), device) == null) {
                byTargetName.add(device.id());
            }
        }
        return new Join(found, gaps, byAddress, byTargetName);
    }

    /**
     * The one Tufin firewall of the target's vendor with its exact name, else with that name in another case; {@code null}:
     * none or several. Several of one name of which one is the parent of all others are a cluster: only the cluster is taken.
     */
    private static TufinDevice byName(EstateFacts.TargetName target, List<TufinDevice> firewalls) {
        List<TufinDevice> ofFamily = firewalls.stream()
                .filter(d -> TufinRuleQueryRunner.family(d) == target.family()).toList();
        List<TufinDevice> mine = ofFamily.stream().filter(d -> d.name().equals(target.name())).toList();
        if (mine.isEmpty()) mine = ofFamily.stream().filter(d -> d.name().equalsIgnoreCase(target.name())).toList();
        if (mine.size() < 2) return mine.isEmpty() ? null : mine.get(0);
        for (TufinDevice cluster : mine) {
            if (mine.stream().allMatch(d -> d == cluster || cluster.id().equals(d.parentId()))) return cluster;
        }
        return null;
    }

    /** At most {@value #SUGGESTIONS} names that are spelled nearly the same or hold one another. */
    private static List<Close> close(String asked, List<TufinDevice> devices, EstateFacts estate) {
        String wanted = letters(asked);
        if (wanted.isEmpty()) return List.of();
        Map<String, Close> candidates = new LinkedHashMap<>();
        devices.forEach(d -> candidates.putIfAbsent(d.name(), new Close(d.name(), TUFIN)));
        estate.policyNames().forEach(p -> candidates.putIfAbsent(p, new Close(p, POLICY)));
        estate.deviceNames().forEach(n -> candidates.putIfAbsent(n, new Close(n, "DEVICE")));
        estate.clusterNames().forEach(n -> candidates.putIfAbsent(n, new Close(n, "CLUSTER")));
        int limit = Math.max(2, wanted.length() / 4);
        Map<Close, Integer> near = new LinkedHashMap<>();
        for (Close candidate : candidates.values()) {
            String other = letters(candidate.name());
            // The asked name itself is no suggestion (a policy of that name whose firewalls Tufin does not list).
            if (other.isEmpty() || candidate.name().equalsIgnoreCase(asked)) continue;
            int distance = distance(wanted, other);
            boolean holds = Math.min(wanted.length(), other.length()) >= 4
                    && (wanted.contains(other) || other.contains(wanted));
            if (distance <= limit || holds) near.put(candidate, Math.min(distance, holds ? limit : distance));
        }
        return near.entrySet().stream()
                .sorted(Map.Entry.<Close, Integer>comparingByValue().thenComparing(e -> e.getKey().name(), Comparator.naturalOrder()))
                .limit(SUGGESTIONS).map(Map.Entry::getKey).toList();
    }

    private static String letters(String name) {
        return name.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]", "");
    }

    private static int distance(String a, String b) {
        int[] previous = new int[b.length() + 1];
        int[] current = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) previous[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            current[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int change = previous[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1);
                current[j] = Math.min(change, Math.min(previous[j], current[j - 1]) + 1);
            }
            int[] swap = previous;
            previous = current;
            current = swap;
        }
        return previous[b.length()];
    }
}
