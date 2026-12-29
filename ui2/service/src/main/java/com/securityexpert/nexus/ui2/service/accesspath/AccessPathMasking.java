package com.securityexpert.nexus.ui2.service.accesspath;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The aiview projection of an access path result, with the pseudonyms the policy and trace screens give the same values.
 * Anything it cannot classify is pseudonymized or withheld, never passed through.
 */
final class AccessPathMasking {

    private static final Pattern RULE_NUMBER = Pattern.compile("[0-9][0-9.\\-]{0,19}");
    private static final Pattern WORD = Pattern.compile("[A-Za-z][A-Za-z_\\-]{0,39}");
    private static final Pattern PORT = Pattern.compile("((tcp|udp|[0-9]{1,3}) )?[0-9]{1,5}(-[0-9]{1,5})?|ip [0-9]{1,3}");
    private static final List<String> ACTIONS = List.of("accept", "allow", "permit", "deny", "drop", "reject", "block", "reset",
            "reset-client", "reset-server", "reset-both");

    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ips;

    AccessPathMasking(TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        this.names = names;
        this.ips = ips;
    }

    /** Without both maskers nothing can be shown to aiview. */
    boolean available() {
        return names != null && ips != null;
    }

    String address(String value) {
        return value == null ? null : ips.mask(value);
    }

    /** A network written {@code a.b.c.d/len}: the same pseudonym whatever was masked before. */
    String network(String cidr) {
        return cidr == null ? null : ips.maskNetworkWithoutSideEffects(cidr);
    }

    List<String> addresses(List<String> values) {
        return values.stream().map(this::address).toList();
    }

    /** A firewall or another hop of a path. */
    String device(String name) {
        return name == null ? null : names.maskFreeTextHost(name);
    }

    String queryName(String name) {
        return name == null ? null : names.maskPolicyName("name", name);
    }

    String ruleName(String name) {
        return name == null || name.isEmpty() ? name : names.maskPolicyName("rule", name);
    }

    String uid(String uid) {
        return uid == null || uid.isEmpty() ? uid : names.maskPolicyName("uuid", uid);
    }

    String ruleNumber(String number) {
        return number == null || number.isEmpty() || RULE_NUMBER.matcher(number).matches() ? number : null;
    }

    String listName(String name) {
        return name == null || name.isEmpty() ? name : names.maskPolicyName("section", name);
    }

    static String action(String action) {
        return action == null || action.isEmpty() || ACTIONS.contains(action.toLowerCase(java.util.Locale.ROOT)) ? action : "UNKNOWN";
    }

    /** A closed vendor or device-type word; anything with a digit or a dot could be a name. */
    static String word(String value) {
        return value == null || value.isEmpty() || WORD.matcher(value).matches() ? value : "other";
    }

    /** A source, destination, service or application value of a rule; {@code namespace} is the fallback object class. */
    String value(String text, String type, String namespace) {
        if (text == null || text.isEmpty() || AccessPathEvaluator.isAll(List.of(text))) return text;
        if (isAddress(text)) return ips.mask(text);
        return names.maskPolicyName(type == null || type.isEmpty() ? namespace : objectClass(type), text);
    }

    private static boolean isAddress(String text) {
        int slash = text.indexOf('/');
        if (slash < 0) return AccessPathInput.isIpv4(text);
        String length = text.substring(slash + 1);
        return length.matches("[0-9]{1,2}") && AccessPathInput.isIpv4(text.substring(0, slash));
    }

    /** As the policy screens name the pseudonym's class. */
    private static String objectClass(String type) {
        if (type.startsWith("service-") && !type.equals("service-group")) return "service";
        return switch (type) {
            case "host", "network", "address-range" -> "address";
            case "group-with-exclusion" -> "group";
            default -> type;
        };
    }

    /** One member of a rule's source, destination or service: group and member names, its value and the groups on the way. */
    Map<String, Object> member(Map<String, Object> member, String namespace) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("group", member.get("group") instanceof String g && !g.isEmpty() ? names.maskPolicyName("group", g) : "");
        out.put("member", value(member.get("member") instanceof String m ? m : null, null, namespace));
        out.put("value", member.get("value") instanceof String v ? memberValue(v) : null);
        out.put("path", member.get("path") instanceof List<?> path
                ? path.stream().map(p -> names.maskPolicyName("group", String.valueOf(p))).toList() : List.of());
        return out;
    }

    /** A port is no identity, an address or network is masked, a range on both ends; anything else is withheld. */
    private String memberValue(String value) {
        if (value.isEmpty() || PORT.matcher(value).matches()) return value;
        if (isAddress(value)) return ips.mask(value);
        String[] range = value.split(" - ", -1);
        if (range.length == 2 && AccessPathInput.isIpv4(range[0]) && AccessPathInput.isIpv4(range[1])) {
            return ips.mask(range[0]) + " - " + ips.mask(range[1]);
        }
        return "withheld";
    }

    List<Map<String, Object>> values(List<Map<String, Object>> values, String namespace) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> value : values) {
            Map<String, Object> row = new LinkedHashMap<>();
            String type = value.get("type") instanceof String t ? t : null;
            row.put("name", value(value.get("name") instanceof String n ? n : null, type, namespace));
            row.put("type", word(type));
            out.add(row);
        }
        return out;
    }
}
