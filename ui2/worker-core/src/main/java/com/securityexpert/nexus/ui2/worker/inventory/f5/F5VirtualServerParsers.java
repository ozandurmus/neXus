package com.securityexpert.nexus.ui2.worker.inventory.f5;

import static java.util.Map.entry;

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
 * S7 virtual servers. A pure function over one answer and the {@link F5Scope}. {@code list} omits defaults: only four absent
 * properties have a documented one (contract 5: enabled, {@code vlans-disabled}, {@code pool none}, no iRules); every other
 * absent property is UNKNOWN. iRule and policy names are never kept, only whether there is one. A {@code %} route domain
 * suffix is not measured: a value that carries one is UNKNOWN, and so is the route domain of the virtual server.
 */
public final class F5VirtualServerParsers {
    private F5VirtualServerParsers() {}

    /** The closed set; only {@code ip-forward} is established, so only FORWARDING and UNKNOWN are produced. */
    public enum Kind { STANDARD, FORWARDING, OTHER, UNKNOWN }

    public enum Protocol { TCP, UDP, SCTP }

    public enum VlanMode { ENABLED, DISABLED }

    /** {@code lsn} is not modelled and reads as UNKNOWN. */
    public enum SourceTranslation { AUTOMAP, SNAT, NONE }

    /**
     * One virtual server. Names are held in memory to join rows.
     *
     * @param pool     empty when the virtual server has no pool
     * @param snatPool a value only with {@link SourceTranslation#SNAT}
     */
    public record VirtualServer(NitroName name, Kind kind, NitroValue<Boolean> enabled, NitroValue<String> address,
            NitroValue<Integer> port, NitroValue<String> mask, NitroValue<Protocol> protocol, NitroValue<String> source,
            NitroValue<Integer> routeDomain, NitroValue<VlanMode> vlanMode, NitroValue<List<NitroName>> vlans,
            NitroValue<Optional<NitroName>> pool, NitroValue<Boolean> rules, NitroValue<Boolean> policies,
            NitroValue<Boolean> translateAddress, NitroValue<Boolean> translatePort,
            NitroValue<SourceTranslation> sourceTranslation, NitroValue<NitroName> snatPool) {}

    /**
     * The service names tmsh may print instead of a number, each with its one port in the IANA Service Name and Transport
     * Protocol Port Number Registry (checked 2026-12-25). Any other word, {@code any} included, is UNKNOWN.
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

    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,5}");
    private static final Map<String, Protocol> PROTOCOLS =
            Map.of("tcp", Protocol.TCP, "udp", Protocol.UDP, "sctp", Protocol.SCTP);
    private static final Map<String, Boolean> TRANSLATE = Map.of("enabled", true, "disabled", false);
    private static final Map<String, SourceTranslation> TRANSLATIONS = Map.of("automap", SourceTranslation.AUTOMAP,
            "snat", SourceTranslation.SNAT, "none", SourceTranslation.NONE);

    private record Destination(NitroValue<String> address, NitroValue<Integer> port) {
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
        NitroValue<String> source = F5Answer.text(object, "source");
        boolean suffixed = F5NetworkParsers.suffixed(written) || F5NetworkParsers.suffixed(source);
        Destination destination = destination(written);
        if (source.known() && !F5NetworkParsers.prefix(source.value())) source = NitroValue.unknown(Unknown.BAD_VALUE);

        NitroValue<SourceTranslation> translation;
        NitroValue<NitroName> snatPool;
        List<Entry> found = F5Answer.property(object, "source-address-translation");
        if (found.size() != 1 || found.get(0).block() == null) {
            translation = NitroValue.unknown(found.isEmpty() ? Unknown.MISSING
                    : found.size() > 1 ? Unknown.AMBIGUOUS : Unknown.WRONG_TYPE);
        } else {
            translation = F5Answer.word(found.get(0), "type", TRANSLATIONS);
        }
        if (!translation.known()) snatPool = NitroValue.unknown(translation.reason());
        else if (translation.value() != SourceTranslation.SNAT) snatPool = NitroValue.unknown(Unknown.NOT_LISTED);
        else snatPool = F5Answer.reference(found.get(0), "pool");

        NitroValue<Boolean> forward = choice(object, "ip-forward", null, false);
        Kind kind = forward.known() && forward.value() ? Kind.FORWARDING : Kind.UNKNOWN;

        NitroValue<Boolean> vlansEnabled = choice(object, "vlans-enabled", "vlans-disabled", false);
        NitroValue<VlanMode> vlanMode = vlansEnabled.known()
                ? NitroValue.of(vlansEnabled.value() ? VlanMode.ENABLED : VlanMode.DISABLED)
                : NitroValue.unknown(vlansEnabled.reason());

        return new VirtualServer(F5Answer.name(object), kind, choice(object, "enabled", "disabled", true),
                destination.address(), destination.port(), mask(object, destination.address()),
                F5Answer.word(object, "ip-protocol", PROTOCOLS), source,
                suffixed ? NitroValue.unknown(Unknown.BAD_VALUE) : scope.routeDomain(), vlanMode,
                F5Answer.names(object, "vlans"), pool(object), present(object, "rules", NitroValue.of(false)),
                present(object, "policies", NitroValue.unknown(Unknown.MISSING)),
                F5Answer.word(object, "translate-address", TRANSLATE), F5Answer.word(object, "translate-port", TRANSLATE),
                translation, snatPool);
    }

    /** IPv4 {@code address:port}, IPv6 {@code address.port}. */
    private static Destination destination(NitroValue<String> written) {
        if (!written.known()) return Destination.unknown(written.reason());
        String value = written.value();
        if (F5NetworkParsers.suffixed(written)) return Destination.unknown(Unknown.BAD_VALUE);
        int colon = value.lastIndexOf(':');
        int split = colon > 0 && NxosAddresses.ipv4(value.substring(0, colon)) ? colon : value.lastIndexOf('.');
        if (split <= 0) return Destination.unknown(Unknown.BAD_VALUE);
        String host = value.substring(0, split);
        if (split != colon && !ipv6(host)) return Destination.unknown(Unknown.BAD_VALUE);
        return new Destination(NitroValue.of(host), port(value.substring(split + 1)));
    }

    /** A dotted tail is only an embedded IPv4 address, so that a destination without a port is not cut in two. */
    private static boolean ipv6(String host) {
        return NxosAddresses.ipv6(host)
                && (host.indexOf('.') < 0 || NxosAddresses.ipv4(host.substring(host.lastIndexOf(':') + 1)));
    }

    private static NitroValue<Integer> port(String written) {
        if (NUMBER.matcher(written).matches()) {
            int number = Integer.parseInt(written);
            return number <= 65_535 ? NitroValue.of(number) : NitroValue.unknown(Unknown.BAD_VALUE);
        }
        Integer named = PORT_NAMES.get(written);
        return named == null ? NitroValue.unknown(Unknown.UNKNOWN_WORD) : NitroValue.of(named);
    }

    /** A mask written as an address of the destination's family. */
    private static NitroValue<String> mask(Entry object, NitroValue<String> address) {
        NitroValue<String> mask = F5Answer.text(object, "mask");
        if (!mask.known()) return mask;
        boolean four = NxosAddresses.ipv4(mask.value());
        if (!four && !ipv6(mask.value())) return NitroValue.unknown(Unknown.BAD_VALUE);
        return address.known() && four != NxosAddresses.ipv4(address.value())
                ? NitroValue.unknown(Unknown.CONFLICT) : mask;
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

    /** Whether a list property names anything; the names themselves are not read out. */
    private static NitroValue<Boolean> present(Entry object, String property, NitroValue<Boolean> absent) {
        List<Entry> found = F5Answer.property(object, property);
        if (found.isEmpty()) return absent;
        if (found.size() > 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        Entry entry = found.get(0);
        if (entry.block() != null) return NitroValue.of(!entry.block().isEmpty());
        return entry.words().equals(List.of(property, "none")) ? NitroValue.of(false)
                : NitroValue.unknown(Unknown.WRONG_TYPE);
    }
}
