package com.securityexpert.nexus.ui2.service.report;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;

/**
 * Tufin's stored answers as the source reach report reads them: which firewalls Tufin's path passes. Tufin's verdict is not
 * read; the rules answer stays the cell of the stored policy. A firewall of Tufin is one of a stored policy only when every
 * rule UID Tufin gave for it, as the exact string, is in exactly one stored policy (as the path check does); a name is never
 * compared.
 */
final class SourceReachTufin {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    enum Kind { FIREWALLS, NOT_THROUGH_ENTRY, TO_BE_CHECKED, NOT_KNOWN }

    /**
     * What Tufin says about one access. {@code policies}: the policies of the firewalls on its path beside the entry one;
     * {@code unmatched}: names of Tufin that are no stored policy's firewall.
     */
    record Said(Kind kind, List<String> policies, String why, List<String> unmatched) {

        static Said unknown(String why) {
            return new Said(Kind.NOT_KNOWN, List.of(), why, List.of());
        }
    }

    private final Map<SourceReachFirewalls.Access, AccessPathStore.Pair> pairs = new LinkedHashMap<>();
    private final Map<String, String> policyByFirewall = new LinkedHashMap<>();

    /** @param ruleUids the rule UIDs of every stored firewall policy by policy id; asked only when there is an answer */
    SourceReachTufin(List<AccessPathStore.Pair> stored, Supplier<Map<String, Set<String>>> ruleUids) {
        Map<String, Set<String>> byFirewall = new LinkedHashMap<>();
        for (AccessPathStore.Pair pair : stored) {
            var access = new SourceReachFirewalls.Access(pair.sourceIp(), pair.destinationIp(), pair.service());
            AccessPathStore.Pair held = pairs.get(access);
            if (held == null || !"DONE".equals(held.state())) pairs.put(access, pair);
            for (AccessPathStore.RuleRow rule : pair.rules()) {
                if (rule.ruleUid() != null && !rule.ruleUid().isBlank()) {
                    byFirewall.computeIfAbsent(rule.firewall(), k -> new LinkedHashSet<>()).add(rule.ruleUid());
                }
            }
        }
        if (byFirewall.isEmpty()) return;
        Map<String, Set<String>> policies = ruleUids.get();
        byFirewall.forEach((firewall, uids) -> {
            List<String> holders = policies.entrySet().stream().filter(e -> e.getValue().containsAll(uids))
                    .map(Map.Entry::getKey).toList();
            if (holders.size() == 1) policyByFirewall.put(firewall, holders.get(0));
        });
    }

    boolean asked(SourceReachFirewalls.Access access) {
        return pairs.containsKey(access);
    }

    int answered() {
        return (int) pairs.values().stream().filter(p -> "DONE".equals(p.state())).count();
    }

    int failed() {
        return pairs.size() - answered();
    }

    /** {@code null} when the access was not asked. */
    Said said(SourceReachFirewalls.Access access, String entryPolicy) {
        AccessPathStore.Pair pair = pairs.get(access);
        if (pair == null) return null;
        if (!"DONE".equals(pair.state())) {
            return Said.unknown("Tufin did not answer" + (pair.failureCode() == null ? "" : " (" + pair.failureCode() + ")"));
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(Objects.requireNonNullElse(pair.detailJson(), ""));
        } catch (IOException unreadable) {
            root = null;
        }
        if (root == null || !root.path("routes").isArray()) return Said.unknown("Tufin's answer could not be read");
        if (root.path("pathIncomplete").asBoolean()) return Said.unknown("Tufin's path is incomplete");
        if ("NO_ROUTE".equals(pair.verdict()) || root.path("routes").isEmpty()) return Said.unknown("Tufin found no route");

        Set<Set<String>> behind = new LinkedHashSet<>();
        Set<String> unmatched = new LinkedHashSet<>();
        int avoiding = 0;
        int passing = 0;
        for (JsonNode route : root.path("routes")) {
            Set<String> firewalls = new LinkedHashSet<>();
            route.path("firewalls").forEach(f -> firewalls.add(f.path("name").asText()));
            Set<String> ordered = new LinkedHashSet<>();
            route.path("hops").forEach(h -> {
                if (firewalls.contains(h.path("name").asText())) ordered.add(h.path("name").asText());
            });
            ordered.addAll(firewalls);
            boolean entry = false;
            Set<String> others = new LinkedHashSet<>();
            List<String> open = new ArrayList<>();
            for (String name : ordered) {
                String policy = policyByFirewall.get(name);
                if (policy == null) open.add(name);
                else if (policy.equals(entryPolicy)) entry = true;
                else others.add(policy);
            }
            unmatched.addAll(open);
            if (entry) {
                passing++;
                behind.add(others);
            } else if (open.isEmpty()) {
                avoiding++;
            }
        }
        if (!unmatched.isEmpty()) {
            return new Said(Kind.NOT_KNOWN, List.of(), "Tufin names a firewall that matches no one stored policy",
                    List.copyOf(unmatched));
        }
        if (avoiding > 0 && passing == 0) return new Said(Kind.NOT_THROUGH_ENTRY, List.of(), "", List.of());
        if (avoiding > 0) return new Said(Kind.TO_BE_CHECKED, List.of(), "some of Tufin's routes avoid the entry firewall", List.of());
        if (behind.size() > 1) return new Said(Kind.TO_BE_CHECKED, List.of(), "Tufin's routes pass different firewalls", List.of());
        return new Said(Kind.FIREWALLS, List.copyOf(behind.iterator().next()), "", List.of());
    }
}
