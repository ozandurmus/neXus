package com.securityexpert.nexus.ui2.service.overview;

import java.io.Reader;
import java.io.StringReader;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

/**
 * The server-side twin of {@code ui2/frontend/src/screens/configurationProjection.ts}
 * (OVERVIEW_EXCEPTION_SCREEN_CONTRACT §5.1): the same rules, the same row keys, the same MEMBER-specific
 * exemptions, so the Overview's cluster DIFF count equals what the Configuration screen shows. Only the parts
 * the DIFF count needs are ported (rows: section, setting, key, value, origin); snapshot tiles stay in the
 * browser. A shared fixture test pins the two implementations together.
 */
public final class ConfigurationProjection {

    public record Row(String section, String setting, String key, String value, boolean memberSpecific) {
    }

    public record ClusterDiff(int diffCount, int settingCount, List<String> diffSections, Map<String, Integer> signatures) {
        public ClusterDiff(int diffCount, int settingCount, List<String> diffSections) {
            this(diffCount, settingCount, diffSections, Map.of());
        }
    }

    private ConfigurationProjection() {
    }

    private static final Map<String, String> ACRONYMS = Map.ofEntries(
            Map.entry("dns", "DNS"), Map.entry("ntp", "NTP"), Map.entry("ssh", "SSH"), Map.entry("ssl", "SSL"),
            Map.entry("snmp", "SNMP"), Map.entry("aaa", "AAA"), Map.entry("arp", "ARP"), Map.entry("ip", "IP"),
            Map.entry("ipv4", "IPv4"), Map.entry("ipv6", "IPv6"), Map.entry("vs", "VS"), Map.entry("vsx", "VSX"),
            Map.entry("ha", "HA"), Map.entry("lldp", "LLDP"), Map.entry("rip", "RIP"), Map.entry("ospf", "OSPF"),
            Map.entry("bgp", "BGP"), Map.entry("mtu", "MTU"), Map.entry("lcd", "LCD"), Map.entry("url", "URL"),
            Map.entry("tls", "TLS"), Map.entry("nat", "NAT"), Map.entry("vlan", "VLAN"), Map.entry("id", "ID"),
            Map.entry("mgmt", "Mgmt"));

    static String titleCase(String token) {
        List<String> out = new ArrayList<>();
        for (String t : token.split("[-_]")) {
            if (t.isEmpty()) {
                continue;
            }
            String acronym = ACRONYMS.get(t.toLowerCase(Locale.ROOT));
            out.add(acronym != null ? acronym : Character.toUpperCase(t.charAt(0)) + t.substring(1));
        }
        return String.join(" ", out);
    }

    private static final class Builder {
        final List<Row> rows = new ArrayList<>();
        final Map<String, Integer> counters = new HashMap<>();

        void push(String section, String setting, String value, boolean memberSpecific) {
            String base = section + "|" + setting;
            int n = counters.merge(base, 1, Integer::sum);
            rows.add(new Row(section, setting, n == 1 ? base : base + "#" + n, value, memberSpecific));
        }
    }

    // ---------------------------------------------------------------------------------------------- Check Point

    private record CpRule(List<String> prefix, String section, int nameTokens, Function<List<String>, String> label,
            boolean member) {
    }

    private static CpRule rule(String prefix, String section, int nameTokens) {
        return new CpRule(List.of(prefix.split(" ")), section, nameTokens, null, false);
    }

    private static CpRule rule(String prefix, String section, int nameTokens, Function<List<String>, String> label) {
        return new CpRule(List.of(prefix.split(" ")), section, nameTokens, label, false);
    }

    private static final List<CpRule> CP_RULES = List.of(
            new CpRule(List.of("hostname"), "System", 0, t -> "Hostname", true),
            rule("domainname", "System", 0, t -> "Domain"),
            rule("timezone", "System", 0, t -> "Timezone"),
            rule("format", "System", 1),
            rule("dns primary", "DNS", 0, t -> "Primary DNS"),
            rule("dns secondary", "DNS", 0, t -> "Secondary DNS"),
            rule("dns tertiary", "DNS", 0, t -> "Tertiary DNS"),
            rule("dns", "DNS", 1),
            rule("ntp server primary", "NTP", 0, t -> "Primary NTP Server"),
            rule("ntp server secondary", "NTP", 0, t -> "Secondary NTP Server"),
            rule("ntp", "NTP", 1),
            rule("inactivity-timeout", "Management", 0, t -> "Inactivity Timeout"),
            rule("management", "Management", 1),
            rule("web", "Management", 1),
            rule("ssh", "Management", 1),
            rule("net-access", "Management", 1),
            rule("proxy", "Management", 0, t -> "Proxy"),
            rule("ssl", "Management", 1),
            rule("password-controls", "Password Policy", 1),
            rule("message", "Login Banner", 1),
            rule("syslog", "Logging", 1),
            rule("cluster", "High Availability", 1),
            rule("interface", "Interfaces", 2, t -> "Interface " + (t.isEmpty() ? "" : t.get(0)) + " · "
                    + titleCase(t.size() > 1 ? t.get(1) : "")),
            rule("static-route", "Routing", 1, t -> "Static Route · " + (t.isEmpty() ? "" : t.get(0))),
            rule("ospf", "Routing", 1),
            rule("rip", "Routing", 1),
            rule("bgp", "Routing", 1),
            rule("inbound-route-filter", "Routing", 1),
            rule("router-options", "Routing", 1),
            rule("routedsyslog", "Routing", 0, t -> "Routed Syslog"),
            rule("max-path-splits", "Routing", 0, t -> "Max Path Splits"),
            rule("snmp", "SNMP", 1),
            rule("aaa", "AAA", 1),
            rule("user", "Users", 1, t -> "User · " + (t.isEmpty() ? "" : t.get(0))));

    /** Member-specific by nature: the hostname, member addresses, and (PO, 2026-09-23) the per-interface physical
     * settings -- auto-negotiation, link speed, MTU, receive ring size -- which follow each member's hardware and cabling.
     * Shown per member, never counted as a DIFF. Keep identical to configurationProjection.ts (parity test). */
    private static final Pattern CP_MEMBER_SPECIFIC = Pattern.compile(
            "^(Interface .* · (IPv4 Address|IPv6 Address|Auto Negotiation|Link Speed|MTU|Rx Ringsize)|Hostname)$");

    public static List<Row> checkPoint(String text) {
        Builder b = new Builder();
        for (String raw : text.split("\r?\n")) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#") || !line.startsWith("set ")) {
                continue;
            }
            List<String> tokens = List.of(line.substring(4).strip().split("\\s+"));
            CpRule matched = null;
            for (CpRule r : CP_RULES) {
                boolean ok = r.prefix().size() <= tokens.size();
                for (int i = 0; ok && i < r.prefix().size(); i++) {
                    ok = r.prefix().get(i).equals(tokens.get(i));
                }
                if (ok) {
                    matched = r;
                    break;
                }
            }
            if (matched == null) {
                String setting = titleCase(tokens.get(0)) + (tokens.size() > 1 ? " · " + titleCase(tokens.get(1)) : "");
                String value = String.join(" ", tokens.subList(Math.min(2, tokens.size()), tokens.size()));
                b.push("Other Gaia Configuration", setting, value.isEmpty() ? "on" : value, false);
                continue;
            }
            List<String> after = tokens.subList(matched.prefix().size(), tokens.size());
            List<String> nameTokens = after.subList(0, Math.min(matched.nameTokens(), after.size()));
            String value = String.join(" ", after.subList(Math.min(matched.nameTokens(), after.size()), after.size()));
            String setting;
            if (matched.label() != null) {
                setting = matched.label().apply(nameTokens);
            } else {
                StringBuilder s = new StringBuilder(titleCase(matched.prefix().get(matched.prefix().size() - 1)));
                if (!nameTokens.isEmpty()) {
                    s.append(" · ").append(String.join(" · ", nameTokens.stream().map(ConfigurationProjection::titleCase).toList()));
                }
                setting = s.toString();
            }
            boolean member = matched.member() || CP_MEMBER_SPECIFIC.matcher(setting).matches();
            b.push(matched.section(), setting, value.isEmpty() ? "on" : value, member);
        }
        return b.rows;
    }

    // ---------------------------------------------------------------------------------------------- Palo Alto

    record PanRule(Pattern test, String section) {
    }

    static final List<PanRule> PAN_RULES = List.of(
            new PanRule(Pattern.compile("/deviceconfig/system/dns-setting/"), "DNS"),
            new PanRule(Pattern.compile("/deviceconfig/system/ntp-servers/"), "NTP"),
            new PanRule(Pattern.compile("/deviceconfig/system/(permitted-ip|service)/"), "Management Services"),
            new PanRule(Pattern.compile("/deviceconfig/system/(update-schedule|panorama|snmp-setting|login-banner|motd-and-banner)"), "Management"),
            new PanRule(Pattern.compile("/deviceconfig/system/"), "System"),
            new PanRule(Pattern.compile("/deviceconfig/high-availability/"), "High Availability"),
            new PanRule(Pattern.compile("/deviceconfig/setting/management/"), "Management"),
            new PanRule(Pattern.compile("/deviceconfig/setting/"), "Settings"),
            new PanRule(Pattern.compile("/mgt-config/password-complexity/"), "Password Policy"),
            new PanRule(Pattern.compile("/mgt-config/users/"), "Users"),
            new PanRule(Pattern.compile("/shared/log-settings/"), "Logging"),
            new PanRule(Pattern.compile("/network/interface/"), "Interfaces"),
            new PanRule(Pattern.compile("/network/virtual-router/"), "Routing"),
            new PanRule(Pattern.compile("/network/"), "Network Configuration"),
            new PanRule(Pattern.compile("/telemetry|/statistics-service"), "Telemetry"));

    static final Pattern PAN_MEMBER_SPECIFIC = Pattern.compile(
            "/deviceconfig/system/(hostname|ip-address|ipv6-address|netmask|type/[^/]+)$|/high-availability/group/election-option/device-priority$|/high-availability/interface/[^/]+/(ip-address|ipv6-address)$|/high-availability/.*peer-ip[^/]*$");
    private static final Pattern PAN_DROPPED_PART = Pattern.compile("^(deviceconfig|entry|localhost\\.localdomain|vsys1)$");

    static String panLabel(String path, List<String> names) {
        List<String> parts = new ArrayList<>();
        for (String p : path.split("/")) {
            if (!p.isEmpty() && !p.equals("config") && !p.equals("devices") && !p.equals("response") && !p.equals("result")) {
                parts.add(p);
            }
        }
        List<String> cleaned = parts.stream().filter(p -> !PAN_DROPPED_PART.matcher(p).matches() && !names.contains(p)).toList();
        StringBuilder nameSuffix = new StringBuilder();
        for (String n : names) {
            if (!n.equals("localhost.localdomain")) {
                nameSuffix.append(" · ").append(n);
            }
        }
        String label = String.join(" · ", cleaned.subList(Math.max(0, cleaned.size() - 3), cleaned.size()).stream()
                .map(ConfigurationProjection::titleCase).toList());
        if (label.equals("Dns Setting · Servers · Primary") || label.equals("DNS Setting · Servers · Primary")) {
            return "Primary DNS";
        }
        if (label.endsWith("Servers · Secondary") && path.contains("dns-setting")) {
            return "Secondary DNS";
        }
        if (path.contains("ntp-servers/primary-ntp-server")) {
            return "Primary NTP Server";
        }
        if (path.contains("ntp-servers/secondary-ntp-server")) {
            return "Secondary NTP Server";
        }
        return (label.isEmpty() ? titleCase(parts.isEmpty() ? "" : parts.get(parts.size() - 1)) : label) + nameSuffix;
    }

    public static List<Row> paloAlto(String xml) {
        return paloAltoIfReadable(xml).orElse(List.of());
    }

    /** {@link #paloAlto} for a caller that must tell an unreadable document (empty) from one with no settings. */
    public static Optional<List<Row>> paloAltoIfReadable(String xml) {
        return xml == null ? Optional.empty() : paloAltoIfReadable(new StringReader(xml));
    }

    static final Pattern IFACE_PARENT = Pattern.compile("/network/interface/(ethernet|aggregate-ethernet|loopback|vlan|tunnel)(/units)?$");

    /** Subtrees under these tags give no rows (the browser drops them too); they are read only for the counts. */
    private static final Set<String> PAN_COUNTED_ONLY = Set.of("network", "vsys", "shared");

    /**
     * One pass over the document as a stream (never a DOM: one device's text can be about 80 MB, and its tree needs
     * several GiB of heap). Held at any moment: the open elements, the text of the current leaf and the rows.
     */
    static Optional<List<Row>> paloAltoIfReadable(Reader xml) {
        Builder b = new Builder();
        int[] counts = new int[4]; // interfaces, vsys, virtual routers, zones
        StringBuilder path = new StringBuilder();
        StringBuilder text = new StringBuilder();
        List<String> names = new ArrayList<>();
        Deque<int[]> open = new ArrayDeque<>(); // per open element: path length and names size before it
        int countedOnlyDepth = 0; // depth of the outermost network/vsys/shared element, 0 outside one
        boolean leaf = false; // the innermost open element has had no child element
        boolean rootRead = false;
        try {
            XMLInputFactory f = XMLInputFactory.newDefaultFactory();
            f.setProperty(XMLInputFactory.SUPPORT_DTD, false);
            f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
            f.setProperty(XMLInputFactory.IS_NAMESPACE_AWARE, false);
            XMLStreamReader r = f.createXMLStreamReader(xml);
            while (r.hasNext()) {
                int event = r.next();
                int depth = open.size();
                boolean skipped = countedOnlyDepth != 0 && depth > countedOnlyDepth;
                switch (event) {
                    case XMLStreamConstants.DTD -> {
                        return Optional.empty(); // a doctype is refused
                    }
                    case XMLStreamConstants.START_ELEMENT -> {
                        String tag = qualified(r.getPrefix(), r.getLocalName());
                        if ("entry".equals(tag)) {
                            count(path, counts); // path is still the parent's
                        }
                        open.push(new int[] {path.length(), names.size()});
                        path.append('/').append(tag);
                        if (countedOnlyDepth == 0) {
                            String name = nameAttribute(r);
                            if (name != null && !name.isEmpty()) {
                                names.add(name);
                            }
                            if (PAN_COUNTED_ONLY.contains(tag)) {
                                countedOnlyDepth = open.size();
                            }
                        }
                        leaf = true;
                        text.setLength(0);
                    }
                    case XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA, XMLStreamConstants.SPACE -> {
                        if (leaf && !skipped) {
                            text.append(r.getTextCharacters(), r.getTextStart(), r.getTextLength());
                        }
                    }
                    case XMLStreamConstants.END_ELEMENT -> {
                        if (leaf && !skipped) {
                            pushLeaf(path.toString(), names, text.toString().strip(), b);
                        }
                        int[] before = open.pop();
                        path.setLength(before[0]);
                        names.subList(before[1], names.size()).clear();
                        if (depth == countedOnlyDepth) {
                            countedOnlyDepth = 0;
                        }
                        leaf = false;
                        rootRead = open.isEmpty();
                    }
                    default -> {
                    }
                }
            }
        } catch (XMLStreamException | RuntimeException e) {
            return Optional.empty();
        }
        if (!rootRead) {
            return Optional.empty();
        }
        b.push("Network Configuration", "VSYS", String.valueOf(counts[1]), false);
        b.push("Network Configuration", "Virtual Routers", String.valueOf(counts[2]), false);
        b.push("Network Configuration", "Zones", String.valueOf(counts[3]), false);
        b.push("Network Configuration", "Interfaces", String.valueOf(counts[0]), false);
        return Optional.of(b.rows);
    }

    private static String qualified(String prefix, String localName) {
        return prefix == null || prefix.isEmpty() ? localName : prefix + ":" + localName;
    }

    private static String nameAttribute(XMLStreamReader r) {
        for (int i = 0; i < r.getAttributeCount(); i++) {
            if ("name".equals(qualified(r.getAttributePrefix(i), r.getAttributeLocalName(i)))) {
                return r.getAttributeValue(i);
            }
        }
        return null;
    }

    private static void count(StringBuilder parent, int[] counts) {
        if (IFACE_PARENT.matcher(parent).find()) {
            counts[0]++;
        }
        if (endsWith(parent, "/vsys")) {
            counts[1]++;
        }
        if (endsWith(parent, "/network/virtual-router")) {
            counts[2]++;
        }
        if (endsWith(parent, "/zone")) {
            counts[3]++;
        }
    }

    private static boolean endsWith(StringBuilder value, String suffix) {
        int from = value.length() - suffix.length();
        return from >= 0 && value.indexOf(suffix, from) == from;
    }

    private static void pushLeaf(String here, List<String> names, String value, Builder b) {
        if ("[REDACTED]".equals(value)) {
            return;
        }
        String section = "Other";
        for (PanRule r : PAN_RULES) {
            if (r.test().matcher(here).find()) {
                section = r.section();
                break;
            }
        }
        boolean member = PAN_MEMBER_SPECIFIC.matcher(here).find();
        b.push(section, panLabel(here, names), value.isEmpty() ? "(set, no value)" : value, member);
    }

    // ---------------------------------------------------------------------------------------------- Cluster

    /** {@code projectCluster}: a key present on some members only, or with differing values, is a DIFF unless MEMBER-specific. */
    public static ClusterDiff cluster(Map<String, List<Row>> rowsByMember) {
        List<String> memberIds = new ArrayList<>(rowsByMember.keySet());
        Map<String, Row> first = new LinkedHashMap<>();
        Map<String, Map<String, String>> values = new HashMap<>();
        for (String member : memberIds) {
            for (Row r : rowsByMember.get(member)) {
                first.putIfAbsent(r.key(), r);
                values.computeIfAbsent(r.key(), k -> new HashMap<>()).put(member, r.value());
            }
        }
        int diffCount = 0;
        Set<String> sections = new LinkedHashSet<>();
        Map<String, Integer> signatures = new java.util.TreeMap<>();
        for (Map.Entry<String, Row> e : first.entrySet()) {
            Map<String, String> v = values.get(e.getKey());
            boolean missing = v.size() != memberIds.size();
            // A member-specific setting may hold different values, but one set on some members only is a real
            // difference (PO, 2026-09-23): e.g. an MTU configured on one member's bond and absent on the other.
            boolean diff = e.getValue().memberSpecific() ? missing : missing || new java.util.HashSet<>(v.values()).size() > 1;
            if (diff) {
                diffCount++;
                sections.add(e.getValue().section());
                signatures.merge(signature(e.getValue().section(), e.getValue().setting()), 1, Integer::sum);
            }
        }
        return new ClusterDiff(diffCount, first.size(), List.copyOf(sections), Map.copyOf(signatures));
    }

    private static final Set<String> PRINCIPAL_SECTIONS = Set.of("Users", "AAA", "Administrators", "Admins", "Login", "Radius", "Tacacs");
    private static final Pattern IDENTIFIER_LIKE = Pattern.compile("[\\d\\-_:./]");

    /**
     * A setting's normalized signature for measurement: {@code section > component > ... > attribute}, where any token
     * carrying a digit or one of {@code - _ : . /} becomes {@code <x>} (interfaces, VLANs, addresses, object names) and a
     * section that names principals collapses to {@code section > <principal>} -- its components include account
     * names in any position. Never a value; never a device, user or object name.
     */
    static String signature(String section, String setting) {
        if (PRINCIPAL_SECTIONS.contains(section)) {
            return section + " > <principal>";
        }
        List<String> out = new ArrayList<>();
        for (String part : setting.split(" · ")) {
            List<String> tokens = new ArrayList<>();
            for (String t : part.strip().split("\\s+")) {
                tokens.add(IDENTIFIER_LIKE.matcher(t).find() ? "<x>" : t);
            }
            out.add(String.join(" ", tokens));
        }
        return section + " > " + String.join(" > ", out);
    }
}
