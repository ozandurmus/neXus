package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;

/**
 * The one tie between a firewall Tufin names and a stored policy: by its rules, never by the device's name. Every rule UID
 * Tufin gave for the firewall is in the policy (compared as RFC 4122 values); for Palo Alto, whose two sides carry
 * different UIDs, every rule name. Whether exactly one policy or firewall holds them is the caller's question.
 */
public final class TufinFirewallTie {

    private static final Pattern UUID_FORM =
            Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private TufinFirewallTie() {
    }

    /** The rules of one side: what Tufin says of one firewall, or what one stored policy holds. {@code uids}: {@link #uid}. */
    public record Rules(boolean paloAlto, Set<Object> uids, Set<String> names) {

        /** Blank and absent texts are left out. */
        public static Rules of(boolean paloAlto, Collection<String> uidTexts, Collection<String> ruleNames) {
            Set<Object> uids = new LinkedHashSet<>();
            uidTexts.stream().filter(TufinFirewallTie::present).forEach(u -> uids.add(uid(u)));
            Set<String> names = new LinkedHashSet<>();
            ruleNames.stream().filter(TufinFirewallTie::present).forEach(names::add);
            return new Rules(paloAlto, uids, names);
        }

        /** Whether there is nothing a tie could rest on. */
        public boolean empty() {
            return paloAlto ? names.isEmpty() : uids.isEmpty();
        }

        /** Whether this stored policy holds every rule Tufin gave for a firewall. */
        public boolean holds(Rules tufin) {
            if (paloAlto != tufin.paloAlto() || tufin.empty()) {
                return false;
            }
            return paloAlto ? names.containsAll(tufin.names()) : uids.containsAll(tufin.uids());
        }
    }

    /** A UID as its RFC 4122 value (braces and letter case are only notation); anything else stays the exact text. */
    public static Object uid(String text) {
        String bare = text.startsWith("{") && text.endsWith("}") ? text.substring(1, text.length() - 1) : text;
        return UUID_FORM.matcher(bare).matches() ? UUID.fromString(bare) : text;
    }

    /** Whether Tufin's vendor words of a firewall say Palo Alto. */
    public static boolean paloAlto(Collection<String> vendorWords) {
        return vendorWords.stream().filter(TufinFirewallTie::present).map(v -> v.toLowerCase(Locale.ROOT))
                .anyMatch(v -> v.contains("palo") || v.contains("panorama"));
    }

    /**
     * What the stored answers say of each firewall, by Tufin's name of it: every firewall of a route or of a rule row, also
     * one that no rule row names.
     */
    public static Map<String, Rules> named(List<AccessPathStore.Pair> pairs) {
        Map<String, Set<String>> vendors = new LinkedHashMap<>();
        Map<String, Set<String>> uids = new LinkedHashMap<>();
        Map<String, Set<String>> names = new LinkedHashMap<>();
        for (AccessPathStore.Pair pair : pairs) {
            JsonNode routes = routes(pair.detailJson());
            for (JsonNode route : routes) {
                Set<String> firewalls = new LinkedHashSet<>();
                route.path("firewalls").forEach(f -> firewalls.add(f.path("name").asText()));
                firewalls.forEach(f -> vendors.computeIfAbsent(f, k -> new LinkedHashSet<>()));
                for (JsonNode hop : route.path("hops")) {
                    String name = hop.path("name").asText();
                    if (firewalls.contains(name)) {
                        vendors.get(name).add(hop.path("vendor").asText());
                    }
                }
            }
            for (AccessPathStore.RuleRow rule : pair.rules()) {
                vendors.computeIfAbsent(rule.firewall(), k -> new LinkedHashSet<>()).add(rule.vendor());
                uids.computeIfAbsent(rule.firewall(), k -> new LinkedHashSet<>()).add(rule.ruleUid());
                names.computeIfAbsent(rule.firewall(), k -> new LinkedHashSet<>()).add(rule.ruleName());
            }
        }
        Map<String, Rules> out = new LinkedHashMap<>();
        vendors.forEach((firewall, words) -> out.put(firewall, Rules.of(paloAlto(words),
                uids.getOrDefault(firewall, Set.of()), names.getOrDefault(firewall, Set.of()))));
        return out;
    }

    private static JsonNode routes(String detailJson) {
        if (detailJson == null) {
            return MAPPER.missingNode();
        }
        try {
            return MAPPER.readTree(detailJson).path("routes");
        } catch (IOException unreadable) {
            return MAPPER.missingNode();
        }
    }

    private static boolean present(String text) {
        return text != null && !text.isBlank();
    }
}
