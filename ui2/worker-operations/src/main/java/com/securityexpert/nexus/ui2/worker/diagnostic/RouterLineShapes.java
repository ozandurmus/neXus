package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;

/**
 * The line shapes of one router answer: what the lines look like, without what they say. A shape keeps only the words of the
 * closed {@link #KEYWORDS} list, punctuation and spacing; every other word becomes {@code <w>}, a number {@code <n>}, an
 * address {@code <ip>}, a prefix {@code <ip/n>}, a time {@code <t>} and an interface name {@code <if>}. A word in a place
 * where Cisco prints an operator's name (inside quotes, after {@code VRF}, after {@code access list is}, before {@code
 * uptime}, the first column of a VRF table) becomes {@code <w>} even when it is on the list. A line that looks like a secret
 * withholds every shape of the row. Pure function: nothing is logged or kept.
 */
final class RouterLineShapes {
    private RouterLineShapes() {}

    /** At most this many distinct shapes per row are kept. */
    static final int MAX_SHAPES = 40;
    static final int MAX_SHAPE_CHARS = 240;

    /** Cisco's own words from the command references; compared exactly, case included. */
    static final Set<String> KEYWORDS = Arrays.stream((""
            // route codes and legends
            + "Codes C L S R M B D EX O IA N1 N2 E1 E2 E U P H G A I su ia o i l a "
            + "local connected static RIP mobile BGP EIGRP external OSPF inter area NSSA type ISIS IS-IS level summary "
            + "candidate default ODR per-user route periodic downloaded Next hop override LISP application DAGR replicated "
            + "PfR NHRP subscriber "
            // route output
            + "directly via Gateway of last resort is not set subnetted variably subnets subnet masks to network VRF Vrf vrf "
            + "nexthop in Routing Table IP routing table name maximum-paths maximum paths "
            // summaries
            + "Route Source Routes Backup Deleted Memory bytes Networks Subnets Replicates Overhead Total internal "
            // interfaces
            + "Interface Interfaces Internet address Address Secondary secondary line protocol up down Up Down administratively "
            + "shutdown unassigned unnumbered Using IPv4 Broadcast MTU access list Inbound Outgoing outgoing inbound Common "
            + "Helper directed broadcast forwarding Forwarding Routing/Forwarding VPN ACL Proxy ARP ICMP redirects "
            + "unreachables mask replies are always never sent enabled disabled Enabled Disabled vrfid Null0 "
            // vrf tables
            + "Name RD RT AFI SAFI Default Protocols ipv4 ipv6 IPV4 IPV6 Unicast unicast import export "
            // hsrp and vrrp
            + "Active Standby Master Backup Init Listen Learn Speak Grp Prio Pri State Virtual VIP Addr addr Group Time "
            + "Own Owner Pre indicates configured preempt Tracked Master-addr Group-addr vrID "
            // version and inventory
            + "Cisco cisco IOS IOS-XE XR XE Software Version Copyright ROM BOOTLDR uptime System image file processor memory "
            + "Processor board ID Configuration register Compiled by Technical Support NAME DESCR PID VID SN "
            + "weeks week days day hours hour minutes minute years year with of the and for on at from "
            // refusals
            + "Invalid input detected marker Incomplete Ambiguous command Unknown authorized Authorization authorization "
            + "failed Command This task permission denied").split(" ")).collect(Collectors.toUnmodifiableSet());

    private static final Pattern SECRET = Pattern.compile(
            "(?i)\\b(password|passwd|secret|community|key-string|pre-shared|preshared|passphrase)\\b"
                    + "|-----BEGIN|\\bkey\\s+[0-9]\\s+\\S|\\$[0-9]\\$");

    private static final Pattern TOKEN = Pattern.compile(
            // 1 prefix or address (IPv4)
            "(?<ip4>(?<![\\w.])\\d{1,3}(?:\\.\\d{1,3}){3}(?<len4>/\\d{1,2})?(?![\\w]|\\.\\d))"
                    // 2 IPv6: a double colon or at least four groups
                    + "|(?<ip6>(?<![\\w:])(?=[0-9A-Fa-f:]*::|(?:[0-9A-Fa-f]{1,4}:){3})(?:[0-9A-Fa-f]{0,4}:){2,7}"
                    + "[0-9A-Fa-f]{0,4}(?<len6>/\\d{1,3})?(?![\\w:]))"
                    // 3 interface names
                    + "|(?<if>(?<![\\w-])(?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|TenGigE|"
                    + "HundredGigE|FortyGigE|FastEthernet|Ethernet|TenGig|Gi|Te|Fa|Hu|Fo|TF|Serial|Se|Loopback|Lo|"
                    + "tunnel-te|tunnel-ip|Tunnel|Tu|Vlan|Vl|Port-channel|Po|Bundle-Ether|BE|Bundle-POS|BVI|MgmtEth|Mg|POS|"
                    + "ATM|Multilink|Dialer|Virtual-Access|Virtual-Template|nve|PTP|CPP)\\d+(?:/\\w+)*(?:\\.\\d+)?(?::\\d+)?"
                    + "(?![\\w]))"
                    // 4 times and ages
                    + "|(?<t>(?<![\\w.:])(?:\\d{1,2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?|(?:\\d+[ywdhms]){2,})(?![\\w:]))"
                    // 5 words and numbers, hyphen/dot/underscore compounds as one word
                    + "|(?<w>[\\p{L}\\p{N}_]+(?:[-.][\\p{L}\\p{N}_]+)*)");

    private static final Pattern NUMBER = Pattern.compile("\\p{Nd}+(?:\\.\\p{Nd}+)*");

    /** The result: the shapes with their counts in first-seen order, or withheld. */
    record Shapes(List<Map<String, Object>> shapes, long otherShapeLines, boolean withheld) {}

    static Shapes of(Row row, List<String> lines) {
        for (String line : lines) {
            if (SECRET.matcher(line).find()) return new Shapes(List.of(), 0, true);
        }
        boolean vrfTable = row == Row.XR3 || row == Row.IO3;
        Map<String, Long> counts = new LinkedHashMap<>();
        long other = 0;
        for (String line : lines) {
            if (line.isBlank()) continue;
            String shape = shape(line, vrfTable);
            if (counts.containsKey(shape)) counts.merge(shape, 1L, Long::sum);
            else if (counts.size() < MAX_SHAPES) counts.put(shape, 1L);
            else other++;
        }
        List<Map<String, Object>> shapes = new ArrayList<>();
        counts.forEach((shape, count) -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("shape", shape);
            entry.put("count", count);
            shapes.add(entry);
        });
        return new Shapes(shapes, other, false);
    }

    /** One line. {@code vrfTable}: the first column of a data line is a routing table's name. */
    static String shape(String line, boolean vrfTable) {
        String text = line.stripTrailing();
        boolean nameFirst = vrfTable && indent(text) <= 4 && !isTableHeader(text);
        StringBuilder out = new StringBuilder();
        Matcher token = TOKEN.matcher(text);
        int last = 0;
        boolean quoted = false;
        boolean first = true;
        String previous = "";
        String beforePrevious = "";
        String gap = "";
        while (token.find()) {
            gap = text.substring(last, token.start());
            quoted ^= oddQuotes(gap);
            appendPunctuation(out, gap);
            last = token.end();
            String value = token.group();
            String replaced;
            if (token.group("ip4") != null) {
                replaced = token.group("len4") != null ? "<ip/n>" : "<ip>";
            } else if (token.group("ip6") != null) {
                replaced = token.group("len6") != null ? "<ip/n>" : "<ip>";
            } else if (token.group("if") != null) {
                replaced = "<if>";
            } else if (token.group("t") != null) {
                replaced = "<t>";
            } else if (NUMBER.matcher(value).matches()) {
                replaced = "<n>";
            } else {
                boolean name = quoted || (first && nameFirst && !"import".equals(value) && !"export".equals(value))
                        || namedPosition(previous, beforePrevious, gap, value) || followedByUptime(text, token.end());
                replaced = !name && KEYWORDS.contains(value) ? value : "<w>";
            }
            out.append(replaced);
            beforePrevious = previous;
            previous = value;
            first = false;
        }
        appendPunctuation(out, text.substring(last));
        return out.length() <= MAX_SHAPE_CHARS ? out.toString() : out.substring(0, MAX_SHAPE_CHARS) + "...";
    }

    /** Whether Cisco prints an operator's name here. */
    private static boolean namedPosition(String previous, String beforePrevious, String gap, String value) {
        boolean close = gap.equals(" ") || gap.matches(": {0,2}");
        String prior = previous.toLowerCase(Locale.ROOT);
        if (close && (prior.equals("vrf") || (prior.equals("table") && gap.startsWith(":")))) {
            // "Vrf is <name>": the "is" belongs to the sentence, the name follows it.
            return !"default".equals(value) && !"all".equals(value) && !"is".equals(value);
        }
        if (close && previous.equals("is") && beforePrevious.equalsIgnoreCase("vrf")) return !"default".equals(value);
        return close && previous.equals("is") && beforePrevious.equals("list") && !"not".equals(value);
    }

    private static boolean followedByUptime(String text, int end) {
        return text.startsWith(" uptime ", end);
    }

    private static boolean isTableHeader(String line) {
        return Pattern.compile("(?:^|\\s)RD(?:\\s|$)").matcher(line).find()
                && (line.stripLeading().startsWith("Name") || line.stripLeading().startsWith("VRF"));
    }

    private static int indent(String line) {
        int i = 0;
        while (i < line.length() && Character.isWhitespace(line.charAt(i))) i++;
        return i;
    }

    private static boolean oddQuotes(String gap) {
        return gap.chars().filter(c -> c == '"').count() % 2 == 1;
    }

    /** Printable ASCII punctuation and spaces only; anything else is shown as {@code ?}. */
    private static void appendPunctuation(StringBuilder out, String gap) {
        for (int i = 0; i < gap.length(); i++) {
            char c = gap.charAt(i);
            out.append(c >= 0x20 && c < 0x7f ? c : c == '\t' ? ' ' : '?');
        }
    }
}
