package com.securityexpert.nexus.ui2.service.device;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns a stored NX-OS running configuration into the only text that may leave the service
 * (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT section 3). It works by command, never by the look of a value:
 *
 * <ol>
 *   <li>a line that names nothing of a kind that can hold a secret ({@link #SENSITIVE}) is kept;</li>
 *   <li>a line of such a kind that is a known command without a secret ({@link #PLAIN}) is kept;</li>
 *   <li>a line of such a kind that is a known command with a secret ({@link #SECRETS}) keeps the command and gets a fixed
 *       mark in place of each value;</li>
 *   <li>every other line of such a kind is withheld whole, as are the bodies of certificate chains, key blocks and
 *       banners.</li>
 * </ol>
 *
 * <p>There is no switch that returns the text unmasked. Each line also gets its section, from the block it stands in.</p>
 */
public final class NxosConfigMasker {

    /** In place of one secret value. */
    public static final String VALUE = "<withheld>";
    /** In place of a whole line. */
    public static final String LINE = "<line withheld: may hold a secret>";

    public enum Section {
        INTERFACES("interfaces"), VRFS("vrfs"), ROUTES("routes"), ACCESS_LISTS("access_lists"), OTHER("other");

        private final String key;

        Section(String key) {
            this.key = key;
        }

        public String key() {
            return key;
        }
    }

    /**
     * @param number line number in the stored text, from 1
     * @param raw    the stored line, for comparing two versions inside the service only; never serialised
     * @param text   the masked line, the only form that leaves the service
     */
    public record Line(int number, Section section, String raw, String text) {
        /** Never the stored line. */
        @Override public String toString() {
            return number + ": " + text;
        }
    }

    public record Masked(List<Line> lines, int withheldValues, int withheldLines) {
    }

    /**
     * Words of the commands that can hold a secret. The command forms below are partly checked against the vendor's Nexus 9000
     * guides (the decision record says which); a form not listed here is withheld whole when it names one of these words.
     */
    private static final Pattern SENSITIVE = Pattern.compile("(?i)password|passwd|passphrase|pass-phrase|\\bpass\\b|pwd|secret"
            + "|key|community|snmp|rmon|tacacs|radius|ldap|auth|md5|hmac|\\bsha(-?\\d+)?\\b|digest|crypto|cert"
            + "|\\bpriv\\b|private[ -]?key|token|credential|cookie|\\b(cak|ckn|psk|pmk|sak)\\b|pre-shared|username"
            + "|\\buser\\b|encrypt|://[^\\s/]*@");

    /** A name, address or number as one word: no quote, no space. */
    private static final String W = "[\\w.:/+-]+";
    private static final String NAME = "[\\w.-]+";

    /** Commands of a sensitive kind that carry no secret. Matched against the whole line with single spaces. */
    private static final List<Pattern> PLAIN = compile(
            "(no )?feature( [\\w+-]+){1,4}",
            "(no )?password strength-check",
            "userpassphrase (min|max)-length \\d+( (min|max)-length \\d+)?",
            "(no )?service password-recovery",
            "(hostname|switchname) " + NAME,
            "(no )?aaa (authentication|authorization|accounting) (login|commands|config-commands|default|dot1x|cts|network|rejected)"
                    + "( [\\w.+-]+)*",
            "(no )?aaa user default-role",
            "(no )?aaa group server (tacacs\\+|radius|ldap) " + NAME,
            "(no )?(ip|ipv6) (tacacs|radius|ldap) source-interface " + W,
            "tacacs-server (directed-request|deadtime \\d+|timeout \\d+|host " + W + "( (port|timeout) \\d+| single-connection)*)",
            "radius-server (directed-request|deadtime \\d+|timeout \\d+|retransmit \\d+|host " + W
                    + "( (authentication|accounting)| (auth-port|acct-port|timeout|retransmit) \\d+| pac)*)",
            "ldap-server (timeout \\d+|deadtime \\d+|port \\d+|host " + W + "( (port|timeout) \\d+| enable-ssl| referral-disable)*)",
            "(no )?ssh key (rsa|dsa|ecdsa)( \\d+)?( force)?",
            "(no )?ssh (macs|ciphers|kexalgos|keytypes)( [\\w.@+-]+)+",
            "crypto ca trustpoint " + NAME,
            "crypto ca certificate chain " + NAME,
            "(rsakeypair|ecckeypair) " + NAME + "( \\d+)?",
            "nxapi certificate (httpscrt certfile|httpskey keyfile|trustpoint) " + W,
            "(no )?snmp-server enable traps( [\\w-]+){0,5}",
            "(no )?snmp trap link-status",
            "(no )?snmp-server (protocol enable|globalEnforcePriv|tcp-session( auth)?)",
            "snmp-server source-interface( (traps|informs|trap|inform))? " + W,
            "snmp-server aaa-user cache-timeout \\d+",
            "snmp-server engineID local " + W,
            "snmp-server host " + W + " (use-vrf|filter-vrf|source-interface) " + W,
            "rmon event \\d+( log)?( description \\S+)?( owner \\S+)?",
            "rmon (alarm|hcalarm) \\d+( \\S+)+",
            "(no )?logging level [\\w-]+( \\d+)?",
            "rule \\d+ (permit|deny) (read|read-write)( feature(-group)? " + NAME + ")?",
            "(no )?send-community( both| extended| standard)?",
            "set (ip )?(ext)?community( [\\w:.+-]+)+",
            "match (ip )?(ext)?community( [\\w:.-]+)+",
            "(no )?(ip )?(ext|large-)?community-list (standard|expanded) " + NAME + "( seq \\d+)? (permit|deny)( \\S+)+",
            // Access list entries hold addresses and ports only.
            "(\\d+ )?(permit|deny) (ip|ipv6|tcp|udp|icmp|icmpv6|igmp|esp|ahp|gre|eigrp|ospf|pim|sctp|nos|pcp|\\d{1,3})"
                    + "( [\\w./:-]+)+",
            "(ip|ipv6) prefix-list " + NAME + "( seq \\d+)? (permit|deny) [\\w./:]+( (le|ge|eq) \\d+)*",
            "(ip|ipv6|mac) access-list " + NAME,
            "(no )?(ip |ipv6 )?(port )?(access-group|access-class) " + NAME + " (in|out)",
            "(class|class-map|policy-map)( type [\\w-]+)?( match-(any|all))? " + NAME,
            "match access-group name " + NAME,
            "service-policy( type [\\w-]+)? (input|output) " + NAME,
            "route-map " + NAME + " (permit|deny) \\d+",
            "match ip(v6)? address( prefix-list)?( " + NAME + ")+",
            "redistribute " + W + "( " + W + ")? route-map " + NAME,
            "(no )?(ip|ipv6) route [0-9A-Fa-f./:]+( [\\w./:-]+)*",
            "(vrf (context|member)|use-vrf) " + NAME,
            "(no )?ip ospf authentication( message-digest| null| key-chain " + NAME + ")?",
            "(area [\\d.]+ )?authentication( message-digest)?",
            "authentication (md5 )?key-chain " + NAME + "( level-[12])?",
            "authentication-type (md5|cleartext|hmac-sha-\\d+)( level-[12])?",
            "authentication-check( level-[12])?",
            "authentication mode (md5|text)",
            "(no )?isis authentication (key-chain " + NAME + "|check|type (md5|cleartext))( level-[12])?",
            "(no )?isis authentication-(type (md5|cleartext)|check|key-chain " + NAME + ")( level-[12])?",
            "ip authentication mode eigrp " + NAME + " md5",
            "(ip|ipv6) authentication key-chain eigrp " + NAME + " " + NAME,
            "(no )?ip rip authentication (mode (md5|text)|key-chain " + NAME + ")",
            "(no )?ntp authenticate",
            "ntp trusted-key \\d+",
            "ntp (server|peer) " + W + "( (prefer|iburst)| (key|minpoll|maxpoll) \\d+| use-vrf " + NAME + ")*",
            "(no )?key chain " + NAME + "( macsec)?",
            // The number of a key in a chain; a longer word is a connectivity association key name.
            "key \\d{1,5}",
            "cryptographic-algorithm [\\w-]+");

    /** A command with a secret: what stays, and what follows the mark. */
    private record Secret(Pattern pattern, int values, Function<Matcher, String> masked) {
    }

    /** Group 1 stays; everything after it is one secret. */
    private static Secret tail(String keptPrefix) {
        return new Secret(Pattern.compile("(" + keptPrefix + ").+"), 1, m -> m.group(1) + VALUE);
    }

    private static Secret secret(String regex, int values, Function<Matcher, String> masked) {
        return new Secret(Pattern.compile(regex), values, masked);
    }

    private static final String TYPE = "(?:\\d )?";
    private static final List<Secret> SECRETS = List.of(
            // Local users: the name and the password hash or key are both withheld.
            secret("username \\S+ password (\\d )?\\S+( role [\\w-]+)?", 2,
                    m -> "username " + VALUE + " password " + orEmpty(m.group(1)) + VALUE + orEmpty(m.group(2))),
            secret("username \\S+( role [\\w-]+)", 1, m -> "username " + VALUE + m.group(1)),
            secret("username \\S+ sshkey .+", 2, m -> "username " + VALUE + " sshkey " + VALUE),
            secret("username \\S+( passphrase( (lifetime|warntime|gracetime) \\d+)+)", 1, m -> "username " + VALUE + m.group(1)),
            // SNMP users and communities.
            tail("snmp-server user "),
            secret("snmp-server community (\"[^\"]*\"|\\S+)((?: (?:group [\\w-]+|ro|rw|(?:use-acl|use-ipv4acl|use-ipv6acl) "
                    + NAME + "))*)", 1, m -> "snmp-server community " + VALUE + m.group(2)),
            secret("(snmp-server host " + W + " (?:(?:traps|informs) )?version (?:1|2c|3 (?:auth|noauth|priv)) )\\S+"
                    + "((?: udp-port \\d+)?)", 1, m -> m.group(1) + VALUE + m.group(2)),
            secret("(rmon event \\d+ (?:log )?trap )\\S+((?: description \\S+)?(?: owner \\S+)?)", 1,
                    m -> m.group(1) + VALUE + m.group(2)),
            // TACACS+, RADIUS and LDAP keys.
            tail("(?:tacacs|radius)-server (?:host " + W + " )?key " + TYPE),
            tail("ldap-server host " + W + " rootDN "),
            secret("(enable (?:secret|password) " + TYPE + ")\\S+", 1, m -> m.group(1) + VALUE),
            // Routing protocol, HSRP and VRRP keys.
            tail("(?:neighbor " + W + " )?password " + TYPE),
            tail("ip ospf authentication-key " + TYPE),
            tail("ip ospf message-digest-key \\d+ md5 " + TYPE),
            tail("(?:area [\\d.]+ (?:virtual-link [\\d.]+ )?)?authentication-key " + TYPE),
            tail("(?:area [\\d.]+ (?:virtual-link [\\d.]+ )?)?message-digest-key \\d+ md5 " + TYPE),
            tail("isis (?:password|authentication-key) "),
            tail("(?:area|domain)-password "),
            tail("ip authentication mode eigrp " + NAME + " hmac-sha-256 " + TYPE),
            tail("authentication mode hmac-sha-256 " + TYPE),
            secret("(authentication md5 key-string " + TYPE + ")\\S+((?: compatibility)?(?: timeout \\d+)?)", 1,
                    m -> m.group(1) + VALUE + m.group(2)),
            tail("authentication text "),
            secret("authentication (?!key-chain|md5|mode|message-digest|text)\\S+", 1, m -> "authentication " + VALUE),
            tail("ip msdp password " + W + " " + TYPE),
            tail("ip pim hello-authentication ah-md5 " + TYPE),
            tail("bfd authentication [\\w-]+ key-id \\d+ (?:hex-key|key) "),
            // Key chains, MACsec, tunnels, vPC and NTP.
            tail("key-string " + TYPE),
            secret("(key-octet-string " + TYPE + ")\\S+((?: cryptographic-algorithm [\\w-]+)?)", 1,
                    m -> m.group(1) + VALUE + m.group(2)),
            secret("key [0-9A-Fa-f]{6,}", 1, m -> "key " + VALUE),
            tail("tunnel key "),
            tail("pre-shared-key " + TYPE),
            tail("crypto isakmp key "),
            tail("sap pmk "),
            tail("cts device-id "),
            tail("vtp password "),
            secret("(ntp authentication-key \\d+ (?:(?:md5|sha1|sha256|hmac-sha1|hmac-sha2-256|aes128cmac) )?).+", 1,
                    m -> m.group(1) + VALUE));

    private static final Pattern BANNER = Pattern.compile("banner (motd|exec|login) (\\S)(.*)");
    private static final Pattern CERTIFICATE_CONTENT = Pattern.compile("\\s.*|[0-9A-Fa-f ]*|quit|certificate .*");

    private NxosConfigMasker() {
    }

    /** @param raw the stored text; blank lines are left out, every other line keeps its number */
    public static Masked mask(String raw) {
        List<Line> lines = new ArrayList<>();
        int values = 0;
        int withheld = 0;
        Section section = Section.OTHER;
        boolean certificateChain = false;
        boolean keyBlock = false;
        String bannerEnd = null;
        int number = 0;
        for (String stored : (Iterable<String>) raw.lines()::iterator) {
            number++;
            String line = stored.stripTrailing();
            if (line.isEmpty()) {
                continue;
            }
            String command = line.strip().replaceAll("\\s+", " ");
            String indent = line.substring(0, line.length() - line.stripLeading().length());
            String text = null;
            if (bannerEnd != null) {
                if (line.contains(bannerEnd)) {
                    bannerEnd = null;
                }
                text = LINE;
                withheld++;
            } else if (keyBlock) {
                keyBlock = !line.contains("-----END");
                text = indent + LINE;
                withheld++;
            } else {
                if (certificateChain && !CERTIFICATE_CONTENT.matcher(line).matches()) {
                    certificateChain = false;
                }
                // A block starts with a line that is not indented; a comment starts none.
                if (indent.isEmpty() && !command.startsWith("!")) {
                    section = sectionOf(command);
                }
                Matcher banner = BANNER.matcher(command);
                if (certificateChain) {
                    if (command.equals("quit")) {
                        text = line;
                    } else {
                        text = indent + LINE;
                        withheld++;
                    }
                } else if (line.contains("-----BEGIN")) {
                    keyBlock = !line.contains("-----END");
                    text = indent + LINE;
                    withheld++;
                } else if (banner.matches()) {
                    String delimiter = banner.group(2);
                    if (!banner.group(3).contains(delimiter)) {
                        bannerEnd = delimiter;
                    }
                    text = "banner " + banner.group(1) + " " + VALUE;
                    values++;
                } else if (!SENSITIVE.matcher(command).find() || plain(command)) {
                    text = line;
                } else {
                    for (Secret secret : SECRETS) {
                        Matcher m = secret.pattern().matcher(command);
                        if (m.matches()) {
                            text = indent + secret.masked().apply(m);
                            values += secret.values();
                            break;
                        }
                    }
                    if (text == null) {
                        text = indent + LINE;
                        withheld++;
                    }
                }
                certificateChain |= command.startsWith("crypto ca certificate chain ");
            }
            lines.add(new Line(number, section, line, text));
        }
        return new Masked(List.copyOf(lines), values, withheld);
    }

    private static boolean plain(String command) {
        // Free text of the SNMP location and contact: kept only when it names nothing sensitive itself.
        for (String free : List.of("snmp-server location ", "snmp-server contact ")) {
            if (command.startsWith(free)) {
                return !SENSITIVE.matcher(command.substring(free.length())).find();
            }
        }
        return PLAIN.stream().anyMatch(p -> p.matcher(command).matches());
    }

    private static Section sectionOf(String command) {
        String lower = command.toLowerCase(Locale.ROOT);
        if (lower.startsWith("interface ")) {
            return Section.INTERFACES;
        }
        if (lower.startsWith("vrf context ")) {
            return Section.VRFS;
        }
        if (starts(lower, "ip access-list ", "ipv6 access-list ", "mac access-list ", "vlan access-map ", "object-group ")) {
            return Section.ACCESS_LISTS;
        }
        if (starts(lower, "ip route ", "ipv6 route ", "router ", "route-map ", "ip prefix-list ", "ipv6 prefix-list ",
                "ip community-list ", "ip extcommunity-list ", "ip large-community-list ", "ip as-path access-list ")) {
            return Section.ROUTES;
        }
        return Section.OTHER;
    }

    private static boolean starts(String command, String... prefixes) {
        for (String prefix : prefixes) {
            if (command.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String orEmpty(String value) {
        return value == null ? "" : value;
    }

    private static List<Pattern> compile(String... expressions) {
        return java.util.Arrays.stream(expressions).map(Pattern::compile).toList();
    }
}
