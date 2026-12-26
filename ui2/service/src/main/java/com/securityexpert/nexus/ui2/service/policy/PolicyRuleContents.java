package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import java.util.*;

/**
 * What the objects of a rule's Sources, Destinations and Services cells contain, as the three extra cells of {@code rules.csv}
 * ({@code contents=true}). Every top-level object of a cell reads {@code NAME = content}; a group reads
 * {@code GROUP: member = content; member = content} with nested groups flattened to their members (each member once per
 * object, a group that contains itself says so). Cells are joined by " | ", a negated cell is {@code NOT (...)}.
 *
 * <p>Nothing is guessed: a dynamic, unresolved, unreadable or empty object says so in a word. A cell that would be longer
 * than Excel's {@link #MAX_CELL} ends with the number of entries left out, never cut in the middle of one.</p>
 *
 * <p>{@code structure} is the stored object map (types, members and object references); {@code shown} is the map the caller may
 * read (the masked projection for a masked caller, else the same). A value the projection turned into a pseudonym prints
 * {@link #MASKED}. One instance serves one file; it is not thread safe.</p>
 */
final class PolicyRuleContents {
    /** Excel's cell limit (32,767) less one for the formula guard's quote. */
    static final int MAX_CELL = 32_766;
    static final String HEADER = ",Sources contents,Destinations contents,Services contents";
    static final String MASKED = "MASKED";
    private static final String REF_SEP = " | ", MEMBER_SEP = "; ";
    private static final java.util.regex.Pattern LITERAL = java.util.regex.Pattern.compile("[0-9./ -]+|[0-9a-fA-F.:/-]+");

    private final Map<String, PolicyObject> structure, shown;
    private final boolean masked;
    private final Map<String, List<String>> expanded = new HashMap<>();
    private boolean cut;

    PolicyRuleContents(Map<String, PolicyObject> structure, Map<String, PolicyObject> shown, boolean masked) {
        this.structure = structure; this.shown = shown; this.masked = masked;
    }

    /** Whether any cell written by this instance left entries out. */
    boolean cut() { return cut; }

    /** The contents cell of one rule cell ({@code refs}, {@code negated}), as the list body carries it. */
    String cell(Object cell) {
        if (!(cell instanceof Map<?, ?> map) || !(map.get("refs") instanceof List<?> refs) || refs.isEmpty()) return "";
        List<String> units = new ArrayList<>(), separators = new ArrayList<>();
        for (Object ref : refs) {
            List<String> entries = entries(String.valueOf(ref));
            for (int i = 0; i < entries.size(); i++) {
                separators.add(i > 0 ? MEMBER_SEP : units.isEmpty() ? "" : REF_SEP);
                units.add(entries.get(i));
            }
        }
        boolean negated = Boolean.TRUE.equals(map.get("negated"));
        String open = negated ? "NOT (" : "", close = negated ? ")" : "";
        return open + bounded(units, separators, MAX_CELL - open.length() - close.length()) + close;
    }

    private String bounded(List<String> units, List<String> separators, int limit) {
        StringBuilder out = new StringBuilder();
        long total = 0;
        for (int i = 0; i < units.size(); i++) total += separators.get(i).length() + units.get(i).length();
        boolean all = total <= limit;
        int room = all ? limit : limit - leftOut(units.size()).length(), written = 0;
        for (; written < units.size() && out.length() + separators.get(written).length() + units.get(written).length() <= room; written++)
            out.append(separators.get(written)).append(units.get(written));
        if (written < units.size()) {
            cut = true;
            out.append(leftOut(units.size() - written));
        }
        return out.toString();
    }

    private static String leftOut(int count) { return " (+" + count + " members left out)"; }

    /** The entries of one referenced object: one for a plain object, one per member for a group (the first carries the group name). */
    private List<String> entries(String id) {
        return expanded.computeIfAbsent(id, key -> {
            PolicyObject object = structure.get(key);
            if (object == null) return List.of("Unresolved object");
            if (!group(object)) return List.of(leaf(key, object));
            List<String> members = new ArrayList<>();
            expand(key, object, new HashSet<>(), new HashSet<>(), members);
            if (members.isEmpty()) return List.of(name(key) + " = empty group");
            members.set(0, name(key) + ": " + members.get(0));
            return members;
        });
    }

    private void expand(String id, PolicyObject group, Set<String> path, Set<String> listed, List<String> out) {
        path.add(id);
        if (!"RESOLVED".equals(group.status())) out.add("(group not fully read)");
        for (String memberId : group.members()) {
            PolicyObject member = structure.get(memberId);
            if (path.contains(memberId)) out.add(name(memberId) + " = group contains itself");
            else if (!listed.add(memberId)) continue;
            else if (member == null) out.add("Unresolved object");
            else if (!group(member)) out.add(leaf(memberId, member));
            else if (member.members().isEmpty()) out.add(name(memberId) + " = empty group");
            else expand(memberId, member, path, listed, out);
        }
        path.remove(id);
    }

    /** A group that lists members (or is an empty one); a group with exclusion and a dynamic group are leaves. */
    private static boolean group(PolicyObject object) {
        if (!object.members().isEmpty()) return true;
        return Set.of("group", "address-group", "service-group", "application-group").contains(object.type())
            && "RESOLVED".equals(object.status()) && object.values().isEmpty();
    }

    private String name(String id) {
        PolicyObject object = shown.get(id);
        return object == null || object.name() == null ? "Unresolved object" : object.name();
    }

    private String leaf(String id, PolicyObject object) {
        return "any".equals(object.type()) ? "ANY" : name(id) + " = " + content(id, object, new HashSet<>());
    }

    private String content(String id, PolicyObject object, Set<String> path) {
        if ("any".equals(object.type())) return "ANY";
        if ("access-role".equals(object.type())) return role(id, object, path);
        if (object.values().stream().anyMatch(v -> v.startsWith("include: "))) return exclusion(id, object, path);
        if ("DYNAMIC".equals(object.status())) return "dynamic";
        if ("UNRESOLVED".equals(object.status()) || "unresolved".equals(object.type())) return "unresolved";
        if (!"RESOLVED".equals(object.status())) return "not readable";
        String values = values(id, object);
        if (!values.isEmpty()) return values;
        if ("gateway".equals(object.type())) return "address UNKNOWN";
        if ("application-default".equals(object.name())) return "application-default";
        if ("application".equals(object.type())) return "application";
        return "content not recorded";
    }

    /** A Check Point access role: the networks it names, expanded; the users are decided at enforcement time. */
    private String role(String id, PolicyObject object, Set<String> path) {
        List<String> networks = referenced(object, "networks: ", path);
        return "user role, networks: " + (networks.isEmpty() ? "UNKNOWN" : String.join(", ", networks));
    }

    private String exclusion(String id, PolicyObject object, Set<String> path) {
        List<String> include = referenced(object, "include: ", path), except = referenced(object, "except: ", path);
        return "include (" + (include.isEmpty() ? "UNKNOWN" : String.join(", ", include)) + ") except ("
            + (except.isEmpty() ? "UNKNOWN" : String.join(", ", except)) + ")";
    }

    /** The objects named by {@code field: <reference>} values, each as its expanded entries; {@code any} stays ANY. */
    private List<String> referenced(PolicyObject object, String field, Set<String> path) {
        List<String> out = new ArrayList<>();
        for (String value : object.values()) {
            if (!value.startsWith(field)) continue;
            String ref = value.substring(field.length());
            PolicyObject target = structure.get(ref);
            if (ref.equals("any")) out.add("ANY");
            else if (target == null) out.add("Unresolved object");
            else if (!path.add(ref)) out.add(name(ref) + " = refers to itself");
            else {
                if (!group(target)) out.add("any".equals(target.type()) ? "ANY" : name(ref) + " = " + content(ref, target, path));
                else {
                    List<String> members = new ArrayList<>();
                    expand(ref, target, new HashSet<>(path), new HashSet<>(), members);
                    out.add(name(ref) + ": " + (members.isEmpty() ? "empty group" : String.join(MEMBER_SEP, members)));
                }
                path.remove(ref);
            }
        }
        return out;
    }

    /** The stored {@code field: value} lines of one object as addresses or protocol/port. */
    private String values(String id, PolicyObject object) {
        PolicyObject view = shown.getOrDefault(id, object);
        Map<String, List<String>> fields = new LinkedHashMap<>();
        for (int i = 0; i < object.values().size(); i++) {
            String stored = object.values().get(i);
            String visible = i < view.values().size() ? view.values().get(i) : null;
            int colon = stored.indexOf(": ");
            String field = colon < 0 ? "" : stored.substring(0, colon);
            String value;
            if (colon < 0) {
                value = visible != null && (!masked || LITERAL.matcher(visible).matches()) ? visible : MASKED;
            } else {
                value = visible != null && visible.startsWith(field + ": ") ? visible.substring(colon + 2) : MASKED;
            }
            fields.computeIfAbsent(field, k -> new ArrayList<>()).add(value);
        }
        Set<String> out = new LinkedHashSet<>();
        for (String field : List.of("", "ipv4-address", "gateway-ipv4", "ipv6-address", "ip-netmask", "ip-range"))
            out.addAll(fields.getOrDefault(field, List.of()));
        network(out, fields, "subnet4", "mask-length4", "subnet-mask");
        network(out, fields, "subnet6", "mask-length6", "mask-length6");
        for (String[] range : new String[][] {{"ipv4-address-first", "ipv4-address-last"}, {"ipv6-address-first", "ipv6-address-last"},
                {"ip-address-first", "ip-address-last"}})
            if (fields.containsKey(range[0])) out.add(first(fields, range[0]) + "-" + (fields.containsKey(range[1]) ? first(fields, range[1]) : "UNKNOWN"));
        for (String fqdn : fields.getOrDefault("fqdn", List.of())) out.add("fqdn " + fqdn);
        for (String mapped : fields.getOrDefault("vip-mapped", List.of())) out.add("mapped to " + mapped);
        for (String zone : fields.getOrDefault("interface", List.of())) out.add("interface " + zone);
        services(out, fields);
        if ("gateway".equals(object.type()) && !out.isEmpty() && !object.values().contains("gateway-addresses: complete")
                && fields.containsKey("gateway-ipv4"))
            out.add("address list may be incomplete");
        return String.join(", ", out);
    }

    private static String first(Map<String, List<String>> fields, String field) { return fields.get(field).get(0); }

    private static void network(Set<String> out, Map<String, List<String>> fields, String subnet, String length, String mask) {
        if (!fields.containsKey(subnet)) return;
        String suffix = fields.containsKey(length) ? "/" + first(fields, length)
            : fields.containsKey(mask) ? " mask " + first(fields, mask) : " (prefix UNKNOWN)";
        out.add(first(fields, subnet) + suffix);
    }

    private static void services(Set<String> out, Map<String, List<String>> fields) {
        for (String protocol : List.of("tcp", "udp")) {
            String port = "protocol/" + protocol + "/port", source = "protocol/" + protocol + "/source-port";
            if (fields.containsKey(port) || fields.containsKey(source))
                out.add(protocol + "/" + (fields.containsKey(port) ? String.join(",", fields.get(port)) : "any")
                    + (fields.containsKey(source) ? " (source port " + String.join(",", fields.get(source)) + ")" : ""));
        }
        String protocol = fields.containsKey("protocol") ? first(fields, "protocol") : null;
        if (protocol == null && fields.containsKey("port")) out.add("port " + String.join(",", fields.get("port")));
        if (protocol == null) return;
        StringBuilder service = new StringBuilder(protocol);
        if (fields.containsKey("port")) service.append('/').append(String.join(",", fields.get("port")));
        if (fields.containsKey("source-port")) service.append(" (source port ").append(String.join(",", fields.get("source-port"))).append(')');
        if (fields.containsKey("icmp-type")) service.append(" type ").append(first(fields, "icmp-type"));
        if (fields.containsKey("icmp-code")) service.append(" code ").append(first(fields, "icmp-code"));
        if (fields.containsKey("protocol-number")) service.append(' ').append(first(fields, "protocol-number"));
        if (fields.containsKey("exp")) service.append(" (with a match expression)");
        else if (protocol.equals("other") && !fields.containsKey("port")) service.append(" protocol (details not recorded)");
        out.add(service.toString());
    }
}
