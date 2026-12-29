package com.securityexpert.nexus.ui2.worker.inventory.f5;

import static java.util.Map.entry;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Answer.Entry;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * S7 virtual servers. A pure function over one answer and the {@link F5Scope}. {@code list} omits defaults: only these absent
 * properties are read as their default (contract 5 and its amendment of 2026-12-29: enabled, {@code vlans-disabled},
 * {@code pool none}, no iRules, every sender as {@code source}, {@code source-address-translation none}, no policy); every
 * other absent property is UNKNOWN. The word {@code any} is a known value, distinct from UNKNOWN. A property outside
 * {@link #MODELLED} and {@link #HARMLESS} only sets {@code unmodelled}: its name is not kept. iRule and policy names are never
 * kept, only whether there is one. A {@code %} route domain suffix is not measured: a value that carries one is UNKNOWN, and
 * so is the route domain of the virtual server.
 */
public final class F5VirtualServerParsers {
    private F5VirtualServerParsers() {}

    /**
     * The closed set, as far as the answer names it: {@code ip-forward} is FORWARDING, another type word is OTHER. No word
     * names an ordinary server, so STANDARD is never produced.
     */
    public enum Kind { STANDARD, FORWARDING, OTHER, UNKNOWN }

    /** {@code ANY} is the printed word {@code any}. */
    public enum Protocol { TCP, UDP, SCTP, ANY }

    public enum VlanMode { ENABLED, DISABLED }

    /** {@code lsn} is not modelled and reads as UNKNOWN. */
    public enum SourceTranslation { AUTOMAP, SNAT, NONE }

    /** A property whose absence from the answer is counted. */
    public enum Setting {
        DESTINATION("destination"), MASK("mask"), IP_PROTOCOL("ip-protocol"), SOURCE("source"),
        SOURCE_ADDRESS_TRANSLATION("source-address-translation"), POLICIES("policies"), VLANS("vlans"),
        TRANSLATE_ADDRESS("translate-address"), TRANSLATE_PORT("translate-port");

        private final String property;

        Setting(String property) {
            this.property = property;
        }
    }

    /**
     * One virtual server. Names are held in memory to join rows.
     *
     * @param address    empty: the word {@code any}; so for {@code port} and {@code mask}
     * @param source     empty: every sender ({@code any}, or no {@code source} at all)
     * @param pool       empty when the virtual server has no pool
     * @param snatPool   a value only with {@link SourceTranslation#SNAT}
     * @param unmodelled a property outside the modelled and harmless names is listed
     * @param absent     the counted properties the answer did not list, whether or not a default stands for them
     */
    public record VirtualServer(NitroName name, Kind kind, NitroValue<Boolean> enabled,
            NitroValue<Optional<String>> address, NitroValue<Optional<Integer>> port, NitroValue<Optional<String>> mask,
            NitroValue<Protocol> protocol, NitroValue<Optional<String>> source, NitroValue<Integer> routeDomain,
            NitroValue<VlanMode> vlanMode, NitroValue<List<NitroName>> vlans, NitroValue<Optional<NitroName>> pool,
            NitroValue<Boolean> rules, NitroValue<Boolean> policies, NitroValue<Boolean> translateAddress,
            NitroValue<Boolean> translatePort, NitroValue<SourceTranslation> sourceTranslation,
            NitroValue<NitroName> snatPool, boolean unmodelled, Set<Setting> absent) {}

    /**
     * The service names tmsh may print instead of a number, each with its one port in the IANA Service Name and Transport
     * Protocol Port Number Registry (checked 2026-12-25). Any other word but {@code any} is UNKNOWN.
     */
    static final Map<String, Integer> PORT_NAMES = Map.ofEntries(entry("ftp-data", 20), entry("ftp", 21),
            entry("ssh", 22), entry("telnet", 23), entry("smtp", 25), entry("domain", 53), entry("tftp", 69),
            entry("http", 80), entry("kerberos", 88), entry("pop3", 110), entry("sunrpc", 111), entry("nntp", 119),
            entry("ntp", 123), entry("epmap", 135), entry("netbios-ssn", 139), entry("imap", 143), entry("snmp", 161),
            entry("snmptrap", 162), entry("bgp", 179), entry("ldap", 389), entry("https", 443),
            entry("microsoft-ds", 445), entry("submissions", 465), entry("rtsp", 554), entry("nntps", 563),
            entry("submission", 587), entry("ldaps", 636), entry("ftps", 990), entry("imaps", 993), entry("pop3s", 995),
            entry("ms-sql-s", 1433), entry("radius", 1812), entry("radius-acct", 1813), entry("mysql", 3306),
            entry("ms-wbt-server", 3389), entry("sip", 5060), entry("sips", 5061), entry("pcsync-https", 8443));

    private static final String ANY = "any";
    /** Type words other than {@code ip-forward}, each a bare word of the tmsh reference. */
    private static final List<String> OTHER_TYPES = List.of("l2-forward", "reject", "internal", "dhcp-relay");
    /** The older forms of source translation: with one of them, no {@code source-address-translation} is not "none". */
    private static final List<String> OLD_TRANSLATIONS = List.of("snat", "snatpool");
    /** The properties this parser reads. */
    static final Set<String> MODELLED = Set.of("destination", "mask", "ip-protocol", "source",
            "source-address-translation", "ip-forward", "l2-forward", "reject", "internal", "dhcp-relay", "enabled",
            "disabled", "vlans", "vlans-enabled", "vlans-disabled", "pool", "rules", "policies", "translate-address",
            "translate-port");
    /**
     * Properties that change neither whether a packet is forwarded nor its addresses or route: descriptions and counters,
     * the source port, and profiles and limits, which the path answer names as not read. A closed list: a name that is not
     * here or in {@link #MODELLED} makes the virtual server {@code unmodelled}.
     */
    static final Set<String> HARMLESS = Set.of("app-service", "cmp-enabled", "connection-limit", "creation-time",
            "description", "gtm-score", "last-modified-time", "metadata", "mirror", "partition", "profiles", "rate-limit",
            "rate-limit-dst", "rate-limit-mode", "rate-limit-src", "serverssl-use-sni", "source-port", "vs-index");

    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,5}");
    private static final Map<String, Protocol> PROTOCOLS =
            Map.of("tcp", Protocol.TCP, "udp", Protocol.UDP, "sctp", Protocol.SCTP, ANY, Protocol.ANY);
    private static final Map<String, Boolean> TRANSLATE = Map.of("enabled", true, "disabled", false);
    private static final Map<String, SourceTranslation> TRANSLATIONS = Map.of("automap", SourceTranslation.AUTOMAP,
            "snat", SourceTranslation.SNAT, "none", SourceTranslation.NONE);

    private record Destination(NitroValue<Optional<String>> address, NitroValue<Optional<Integer>> port) {
        static Destination unknown(Unknown reason) {
            return new Destination(NitroValue.unknown(reason), NitroValue.unknown(reason));
        }
    }

    public static F5Read<List<VirtualServer>> virtualServers(String answer, F5Scope scope) {
        F5Read<List<Entry>> read = F5Answer.objects(answer, "ltm", "virtual");
        if (!read.read()) return F5Read.notRead(read.state());
        Set<NitroName> seen = new HashSet<>();
        if (!read.value().stream().map(F5Answer::name).allMatch(name -> name != null && seen.add(name))) {
            return F5Read.notRead(State.MALFORMED);
        }
        return F5Read.of(read.value().stream().map(object -> server(object, scope)).toList());
    }

    private static VirtualServer server(Entry object, F5Scope scope) {
        NitroValue<String> written = F5Answer.text(object, "destination");
        NitroValue<String> writtenSource = F5Answer.text(object, "source");
        boolean suffixed = F5NetworkParsers.suffixed(written) || F5NetworkParsers.suffixed(writtenSource);
        Destination destination = destination(written);

        NitroValue<SourceTranslation> translation;
        NitroValue<NitroName> snatPool;
        List<Entry> found = F5Answer.property(object, "source-address-translation");
        if (found.isEmpty()) {
            translation = OLD_TRANSLATIONS.stream().allMatch(old -> F5Answer.property(object, old).isEmpty())
                    ? NitroValue.of(SourceTranslation.NONE) : NitroValue.unknown(Unknown.UNKNOWN_WORD);
        } else if (found.size() != 1 || found.get(0).block() == null) {
            translation = NitroValue.unknown(found.size() > 1 ? Unknown.AMBIGUOUS : Unknown.WRONG_TYPE);
        } else {
            translation = F5Answer.word(found.get(0), "type", TRANSLATIONS);
        }
        if (!translation.known()) snatPool = NitroValue.unknown(translation.reason());
        else if (translation.value() != SourceTranslation.SNAT) snatPool = NitroValue.unknown(Unknown.NOT_LISTED);
        else snatPool = F5Answer.reference(found.get(0), "pool");

        NitroValue<Boolean> vlansEnabled = choice(object, "vlans-enabled", "vlans-disabled", false);
        NitroValue<VlanMode> vlanMode = vlansEnabled.known()
                ? NitroValue.of(vlansEnabled.value() ? VlanMode.ENABLED : VlanMode.DISABLED)
                : NitroValue.unknown(vlansEnabled.reason());

        Set<Setting> absent = EnumSet.noneOf(Setting.class);
        for (Setting setting : Setting.values()) {
            if (F5Answer.property(object, setting.property).isEmpty()) absent.add(setting);
        }
        boolean unmodelled = object.block().stream().anyMatch(line -> line.words().isEmpty()
                || !MODELLED.contains(line.words().get(0)) && !HARMLESS.contains(line.words().get(0)));

        return new VirtualServer(F5Answer.name(object), kind(object), choice(object, "enabled", "disabled", true),
                destination.address(), destination.port(), mask(object, destination.address()),
                F5Answer.word(object, "ip-protocol", PROTOCOLS), source(object, writtenSource),
                suffixed ? NitroValue.unknown(Unknown.BAD_VALUE) : scope.routeDomain(), vlanMode,
                F5Answer.names(object, "vlans"), pool(object), present(object, "rules"), present(object, "policies"),
                F5Answer.word(object, "translate-address", TRANSLATE), F5Answer.word(object, "translate-port", TRANSLATE),
                translation, snatPool, unmodelled, Set.copyOf(absent));
    }

    /** Two type words that exclude each other leave the kind UNKNOWN. */
    private static Kind kind(Entry object) {
        boolean otherListed = OTHER_TYPES.stream().anyMatch(type -> !F5Answer.property(object, type).isEmpty());
        if (!F5Answer.property(object, "ip-forward").isEmpty()) {
            return !otherListed && bare(object, "ip-forward") ? Kind.FORWARDING : Kind.UNKNOWN;
        }
        return OTHER_TYPES.stream().anyMatch(type -> bare(object, type)) ? Kind.OTHER : Kind.UNKNOWN;
    }

    private static boolean bare(Entry object, String property) {
        NitroValue<Boolean> value = choice(object, property, null, false);
        return value.known() && value.value();
    }

    private static NitroValue<Optional<String>> source(Entry object, NitroValue<String> written) {
        if (F5Answer.property(object, "source").isEmpty()) return NitroValue.of(Optional.empty());
        if (!written.known()) return NitroValue.unknown(written.reason());
        if (written.value().equals(ANY)) return NitroValue.of(Optional.empty());
        return F5NetworkParsers.prefix(written.value()) ? NitroValue.of(Optional.of(written.value()))
                : NitroValue.unknown(Unknown.BAD_VALUE);
    }

    /** IPv4 {@code address:port}, IPv6 {@code address.port}; either part may be {@code any}. */
    private static Destination destination(NitroValue<String> written) {
        if (!written.known()) return Destination.unknown(written.reason());
        String value = written.value();
        if (F5NetworkParsers.suffixed(written)) return Destination.unknown(Unknown.BAD_VALUE);
        int colon = value.lastIndexOf(':');
        String first = colon > 0 ? value.substring(0, colon) : "";
        int split = first.equals(ANY) || NxosAddresses.ipv4(first) ? colon : value.lastIndexOf('.');
        if (split <= 0) return Destination.unknown(Unknown.BAD_VALUE);
        String host = value.substring(0, split);
        boolean any = host.equals(ANY);
        if (!any && split != colon && !ipv6(host)) return Destination.unknown(Unknown.BAD_VALUE);
        return new Destination(NitroValue.of(any ? Optional.empty() : Optional.of(host)),
                port(value.substring(split + 1)));
    }

    /** A dotted tail is only an embedded IPv4 address, so that a destination without a port is not cut in two. */
    private static boolean ipv6(String host) {
        return NxosAddresses.ipv6(host)
                && (host.indexOf('.') < 0 || NxosAddresses.ipv4(host.substring(host.lastIndexOf(':') + 1)));
    }

    private static NitroValue<Optional<Integer>> port(String written) {
        if (written.equals(ANY)) return NitroValue.of(Optional.empty());
        if (NUMBER.matcher(written).matches()) {
            int number = Integer.parseInt(written);
            return number <= 65_535 ? NitroValue.of(Optional.of(number)) : NitroValue.unknown(Unknown.BAD_VALUE);
        }
        Integer named = PORT_NAMES.get(written);
        return named == null ? NitroValue.unknown(Unknown.UNKNOWN_WORD) : NitroValue.of(Optional.of(named));
    }

    /** A mask written as an address of the destination's family, or {@code any}. */
    private static NitroValue<Optional<String>> mask(Entry object, NitroValue<Optional<String>> address) {
        NitroValue<String> mask = F5Answer.text(object, "mask");
        if (!mask.known()) return NitroValue.unknown(mask.reason());
        if (mask.value().equals(ANY)) return NitroValue.of(Optional.empty());
        boolean four = NxosAddresses.ipv4(mask.value());
        if (!four && !ipv6(mask.value())) return NitroValue.unknown(Unknown.BAD_VALUE);
        return address.known() && address.value().isPresent() && four != NxosAddresses.ipv4(address.value().get())
                ? NitroValue.unknown(Unknown.CONFLICT) : NitroValue.of(Optional.of(mask.value()));
    }

    /**
     * A property written as a bare word: {@code yes} is true, {@code no} (when there is an opposite word) false, neither is
     * {@code absent}. Both, or either one with a value, is UNKNOWN.
     */
    private static NitroValue<Boolean> choice(Entry object, String yes, String no, boolean absent) {
        List<Entry> on = F5Answer.property(object, yes);
        List<Entry> off = no == null ? List.of() : F5Answer.property(object, no);
        if (!on.isEmpty() && !off.isEmpty()) return NitroValue.unknown(Unknown.CONFLICT);
        if (on.isEmpty() && off.isEmpty()) return NitroValue.of(absent);
        boolean bare = (on.isEmpty() ? off : on).stream().allMatch(e -> e.block() == null && e.words().size() == 1);
        return bare ? NitroValue.of(!on.isEmpty()) : NitroValue.unknown(Unknown.WRONG_TYPE);
    }

    private static NitroValue<Optional<NitroName>> pool(Entry object) {
        if (F5Answer.property(object, "pool").isEmpty()) return NitroValue.of(Optional.empty());
        NitroValue<String> text = F5Answer.text(object, "pool");
        if (!text.known()) return NitroValue.unknown(text.reason());
        return NitroValue.of(text.value().equals("none") ? Optional.empty() : Optional.of(new NitroName(text.value())));
    }

    /** Whether a list property names anything; the names themselves are not read out. Absent: none. */
    private static NitroValue<Boolean> present(Entry object, String property) {
        List<Entry> found = F5Answer.property(object, property);
        if (found.isEmpty()) return NitroValue.of(false);
        if (found.size() > 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        Entry entry = found.get(0);
        if (entry.block() != null) return NitroValue.of(!entry.block().isEmpty());
        return entry.words().equals(List.of(property, "none")) ? NitroValue.of(false)
                : NitroValue.unknown(Unknown.WRONG_TYPE);
    }
}
