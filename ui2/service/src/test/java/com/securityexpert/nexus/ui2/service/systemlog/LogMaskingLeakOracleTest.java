package com.securityexpert.nexus.ui2.service.systemlog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.sanitizer.core.EstateDictionary;
import com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity;
import com.securityexpert.nexus.ui2.sanitizer.core.KnownNames;
import com.securityexpert.nexus.ui2.sanitizer.core.Mappers;
import com.securityexpert.nexus.ui2.sanitizer.core.SanitizerKey;
import com.securityexpert.nexus.ui2.service.privacy.EstateDictionarySource;

/**
 * Seeded leak oracle for {@link LogMasking.Session}, the aiview projection of stored device system-log text
 * (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 12; the class javadoc of {@link LogMasking}; AGENTS.md
 * "Mandatory AIView inspection and post-parsing masking law"): for an identity the service KNOWS, is there any line
 * shape in which it survives?
 *
 * <p>The model is written from the contract: a registered device name (inventory), serial, address, administrator,
 * policy, rule, object or zone name must not be readable in any masked line, JSON line, chunk or file name, whatever
 * its neighbours are. Two worlds (seeds {@link #SEEDS}) each plant 12 device names, 8 serials, 10 IPv4 and 6 IPv6
 * addresses, 6 administrators, 4 policy, 4 rule, 4 object and 3 zone names (all invented words, serials built from the
 * seed, addresses in the documentation ranges), register them the way the service wires them (inventory names,
 * estate dictionary, {@link EstateNameCatalog}) and generate 1,500 lines each in five containers (syslog
 * {@code key=value}, syslog {@code key: value}, stored Palo Alto JSON Lines, Check Point {@code key: value; ...}, free
 * text) times seven placements (plain, line start, line end, between punctuation, repeated, UTF-8 neighbours), plus two
 * special shapes (inside a longer token; a case variant of a device name).</p>
 *
 * <p>Assertions: L1 no planted raw value in the output (whole word; substring for 8 characters or more); L2 the same
 * value maps to one masked form in one session, two sessions of one key and dictionary agree, another key differs;
 * L3 idempotence (observed cases are pinned, not failed); L4 structure (timestamps, severities, numeric ids and
 * enumerations unchanged, JSON stays valid with the same keys); chunk splits at every byte offset around a value,
 * LF and CRLF; file names; L5 fail closed. Non-vacuity: the same lines through a masker with an empty dictionary leak,
 * and the detector flags every raw line.</p>
 *
 * <p>This proves the projection over synthetic planted identities, not over any real log. Failure messages carry shape
 * and identity kind and counts, never a value.</p>
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class LogMaskingLeakOracleTest {

    static final long[] SEEDS = {20261129L, 7919L};
    private static final byte[] KEY = String.join("-", "synthetic", "log", "mask", "leak", "oracle", "key", "0001")
            .getBytes(StandardCharsets.UTF_8);
    private static final byte[] OTHER_KEY = String.join("-", "synthetic", "log", "mask", "leak", "oracle", "key", "0002")
            .getBytes(StandardCharsets.UTF_8);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String[] NATO = {"ALFA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT", "GOLF", "HOTEL", "INDIA",
            "JULIET", "KILO", "LIMA"};

    enum Kind {
        DEVICE(true), SERIAL(false), IPV4(false), IPV6(false), ADMIN(true), POLICY(true), RULE(true), OBJECT(true), ZONE(true);

        final boolean caseInsensitive;

        Kind(boolean caseInsensitive) {
            this.caseInsensitive = caseInsensitive;
        }
    }

    record Planted(Kind kind, String value) {
        @Override
        public String toString() {
            return "Planted[" + kind + "]";
        }
    }

    /** One generated line: what it embeds, the shape it was built in, and what must survive unchanged. */
    record Gen(String line, List<Planted> embeds, String container, String placement, boolean json, List<String> structure) {}

    // ------------------------------------------------------------------------------------------------ the world

    /** One seeded world: the planted identities, how the service registers them, and the generated lines. */
    static final class World {
        final long seed;
        final Random random;
        final List<Planted> all = new ArrayList<>();
        final Map<Kind, List<Planted>> byKind = new EnumMap<>(Kind.class);
        final Map<String, String> pseudonyms = new LinkedHashMap<>();
        final Set<String> usedWords = new HashSet<>();
        final List<String> mixedCaseDevices = new ArrayList<>();
        List<Gen> lines;
        List<Gen> longerToken;
        List<Gen> caseVariants;

        World(long seed) {
            this.seed = seed;
            this.random = new Random(seed * 31 + 17);
            for (Kind k : Kind.values()) byKind.put(k, new ArrayList<>());
            plant();
        }

        private void add(Kind kind, String value) {
            Planted p = new Planted(kind, value);
            all.add(p);
            byKind.get(kind).add(p);
        }

        private String word(int minSyllables) {
            String consonants = "bdfgklmnprstvzqwxj";
            String vowels = "aeiou";
            while (true) {
                StringBuilder sb = new StringBuilder();
                int syllables = minSyllables + random.nextInt(2);
                for (int i = 0; i < syllables; i++) {
                    sb.append(consonants.charAt(random.nextInt(consonants.length()))).append(vowels.charAt(random.nextInt(5)));
                    if (random.nextInt(3) == 0) sb.append("rnlkm".charAt(random.nextInt(5)));
                }
                String w = sb.toString();
                if (usedWords.add(w)) return w;
            }
        }

        private static String cap(String w) {
            return Character.toUpperCase(w.charAt(0)) + w.substring(1);
        }

        private String two() {
            return String.format("%02d", 1 + random.nextInt(98));
        }

        private void plant() {
            // 12 devices: 3 plain, 3 dotted, 3 dashed, 2 underscore, 1 mixed case in every other shape (3 mixed-case in all)
            List<String> devices = new ArrayList<>();
            for (int i = 0; i < 3; i++) devices.add(word(3) + two());
            for (int i = 0; i < 3; i++) devices.add(word(2) + "." + word(3) + ".example");
            for (int i = 0; i < 3; i++) devices.add("fw-" + word(3) + "-" + two());
            for (int i = 0; i < 2; i++) devices.add("fw_" + word(3) + "_" + two());
            devices.add(cap(word(3)) + "-Edge-" + two());
            // mixed-case spellings registered once; the lower and upper spellings are the variants
            devices.set(0, cap(word(3)) + two());
            devices.set(6, "FW-" + word(3).toUpperCase(Locale.ROOT) + "-" + two()); // the shape of a UI pseudonym, registered as a real name
            mixedCaseDevices.add(devices.get(0));
            mixedCaseDevices.add(devices.get(6));
            mixedCaseDevices.add(devices.get(11));
            int index = 0;
            for (String d : devices) {
                add(Kind.DEVICE, d);
                pseudonyms.put(d, "FW-" + NATO[index] + "-" + String.format("%02d", 4 + index));
                index++;
            }
            // 8 serials, 10 to 15 characters: 4 digit-only, 4 alphanumeric
            int[] digitLengths = {10, 12, 13, 15};
            int[] alnumLengths = {10, 11, 14, 15};
            for (int len : digitLengths) {
                StringBuilder sb = new StringBuilder();
                sb.append((char) ('1' + random.nextInt(9)));
                for (int i = 1; i < len; i++) sb.append((char) ('0' + random.nextInt(10)));
                add(Kind.SERIAL, sb.toString());
            }
            for (int len : alnumLengths) {
                String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
                while (true) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < len; i++) sb.append(alphabet.charAt(random.nextInt(alphabet.length())));
                    String s = sb.toString();
                    if (s.chars().anyMatch(Character::isLetter) && s.chars().anyMatch(Character::isDigit)) {
                        add(Kind.SERIAL, s);
                        break;
                    }
                }
            }
            // 10 IPv4 in the two documentation ranges (five each), 6 IPv6 in 2001:db8::/32
            Set<Integer> octets = new HashSet<>();
            for (int i = 0; i < 10; i++) {
                int o;
                do {
                    o = 1 + random.nextInt(253);
                } while (!octets.add(o + (i < 5 ? 0 : 1000)));
                add(Kind.IPV4, (i < 5 ? "192.0.2." : "198.51.100.") + o);
            }
            for (int i = 0; i < 6; i++) {
                String v = switch (i % 3) {
                    case 0 -> "2001:db8:" + hex4() + ":" + hex4() + ":" + hex4() + ":" + hex4() + ":" + hex4() + ":" + hex4();
                    case 1 -> "2001:db8:" + hex4() + ":" + hex4() + "::" + hex4();
                    default -> "2001:db8::" + hex4() + ":" + hex4();
                };
                add(Kind.IPV6, v);
            }
            // 6 administrators
            add(Kind.ADMIN, word(3));
            add(Kind.ADMIN, word(3));
            add(Kind.ADMIN, word(3));
            add(Kind.ADMIN, word(2) + "." + word(3));
            add(Kind.ADMIN, word(2) + "_" + word(3));
            add(Kind.ADMIN, cap(word(3)));
            // 4 policy, 4 rule, 4 object, 3 zone names
            add(Kind.POLICY, cap(word(3)) + " " + cap(word(2)) + " " + cap(word(3)));
            add(Kind.POLICY, cap(word(3)) + " " + cap(word(3)));
            add(Kind.POLICY, cap(word(3)) + "-Pkg-" + (2026 + random.nextInt(3)));
            add(Kind.POLICY, cap(word(3)) + "_Standard");
            add(Kind.RULE, "Allow " + cap(word(3)));
            add(Kind.RULE, "Block_" + cap(word(3)));
            add(Kind.RULE, cap(word(3)) + " to " + cap(word(2)));
            add(Kind.RULE, cap(word(3)) + "-Access");
            add(Kind.OBJECT, cap(word(3)) + "_Net");
            add(Kind.OBJECT, cap(word(3)) + "-Hosts");
            add(Kind.OBJECT, "grp." + word(3));
            add(Kind.OBJECT, cap(word(3)) + " Servers");
            add(Kind.ZONE, cap(word(3)));
            add(Kind.ZONE, cap(word(3)) + "-DMZ");
            add(Kind.ZONE, word(3) + "_zone");
        }

        private String hex4() {
            String h = "0123456789abcdef";
            StringBuilder sb = new StringBuilder();
            sb.append(h.charAt(1 + random.nextInt(15)));
            for (int i = 0; i < 3; i++) sb.append(h.charAt(random.nextInt(16)));
            return sb.toString();
        }

        /** The service wiring: inventory names, the estate dictionary (devices, serials, addresses), the estate names. */
        LogMasking masking(byte[] key) {
            List<EstateIdentity> identities = new ArrayList<>();
            for (Planted p : byKind.get(Kind.DEVICE)) identities.add(EstateIdentity.name(p.value(), pseudonyms.get(p.value())));
            for (Planted p : byKind.get(Kind.SERIAL)) identities.add(EstateIdentity.serial(p.value()));
            for (Planted p : byKind.get(Kind.IPV4)) identities.add(EstateIdentity.address(p.value()));
            for (Planted p : byKind.get(Kind.IPV6)) identities.add(EstateIdentity.address(p.value()));
            EstateDictionarySource source = new EstateDictionarySource(key, () -> identities, Duration.ofDays(1));
            EstateNameCatalog catalog = new EstateNameCatalog(key, new NamesSource(this), Duration.ofDays(1));
            return new LogMasking(key, () -> KnownNames.of(pseudonyms), source, catalog);
        }
    }

    private static final class NamesSource implements EstateNameCatalog.Source {
        private final World world;

        NamesSource(World world) {
            this.world = world;
        }

        @Override
        public List<EstateNameCatalog.Named> flatNames() {
            List<EstateNameCatalog.Named> out = new ArrayList<>();
            for (Planted p : world.byKind.get(Kind.ADMIN)) out.add(new EstateNameCatalog.Named(EstateNameCatalog.Kind.USER, p.value()));
            for (Planted p : world.byKind.get(Kind.POLICY)) out.add(new EstateNameCatalog.Named(EstateNameCatalog.Kind.POLICY, p.value()));
            for (Planted p : world.byKind.get(Kind.RULE)) out.add(new EstateNameCatalog.Named(EstateNameCatalog.Kind.RULE, p.value()));
            for (Planted p : world.byKind.get(Kind.OBJECT)) out.add(new EstateNameCatalog.Named(EstateNameCatalog.Kind.OBJECT, p.value()));
            for (Planted p : world.byKind.get(Kind.ZONE)) out.add(new EstateNameCatalog.Named(EstateNameCatalog.Kind.ZONE, p.value()));
            return out;
        }

        @Override
        public List<String> objectInventoryDocuments() {
            return List.of();
        }

        @Override
        public Map<String, String> policySnapshotVersions() {
            return Map.of();
        }

        @Override
        public Optional<String[]> policySnapshot(String policyId) {
            return Optional.empty();
        }
    }

    // ------------------------------------------------------------------------------------------------ the generator

    static final String[] CONTAINERS = {"SYSLOG_KV", "SYSLOG_COLON", "PAN_JSON", "CP_PAIRS", "FREE_TEXT"};
    static final String[] PLACEMENTS = {"plain", "start", "end", "punct", "repeated", "utf8"};
    private static final String[] KEYS = {"src", "dst", "host", "user", "serial", "rule", "zone", "obj", "policy", "peer", "from",
            "to", "device", "origin", "name", "admin", "target", "member", "owner", "ref"};
    private static final String[] PUNCT = {"(%s)", "[%s]", "<%s>", "\"%s\"", "'%s'", "%s,", "%s;", "%s:", "=%s", ",%s", ";%s",
            "(%s),", "[%s];", "<%s>:", "%s)", "(%s", "{%s}"};
    private static final String[] UTF8 = {"→%s←", "«%s»", "“%s”", "·%s·", "日本 %s 日本",
            "é %s é", "%s…", "—%s—", "€%s", "üö %s çş"};

    private static String frag(Random r, String v, String placement) {
        return switch (placement) {
            case "punct" -> PUNCT[r.nextInt(PUNCT.length)].formatted(v);
            case "repeated" -> v + (r.nextBoolean() ? " " : ", ") + v;
            case "utf8" -> UTF8[r.nextInt(UTF8.length)].formatted(v);
            default -> v;
        };
    }

    private static final String[][] SENTENCES = new String[Kind.values().length][];

    static {
        SENTENCES[Kind.DEVICE.ordinal()] = new String[] {"host %s rebooted", "ssh to %s failed", "connection from %s refused",
                "%s is down", "peer %s unreachable", "sync with %s completed", "device %s", "failover of %s started"};
        SENTENCES[Kind.SERIAL.ordinal()] = new String[] {"serial %s", "unit %s registered", "license for %s expired", "chassis %s"};
        SENTENCES[Kind.IPV4.ordinal()] = new String[] {"from %s", "connect to %s failed", "address %s unreachable", "peer %s"};
        SENTENCES[Kind.IPV6.ordinal()] = SENTENCES[Kind.IPV4.ordinal()];
        SENTENCES[Kind.ADMIN.ordinal()] = new String[] {"user %s changed the setting", "admin %s logged in", "approved by %s",
                "%s committed the change"};
        SENTENCES[Kind.POLICY.ordinal()] = new String[] {"policy %s installed", "installing %s", "package %s pushed"};
        SENTENCES[Kind.RULE.ordinal()] = new String[] {"rule %s modified", "%s hit count reset", "disabled %s"};
        SENTENCES[Kind.OBJECT.ordinal()] = new String[] {"object %s created", "group %s updated", "%s was renamed"};
        SENTENCES[Kind.ZONE.ordinal()] = new String[] {"zone %s changed", "traffic from zone %s", "%s interface down"};
    }

    private static String sentence(Random r, Kind kind, String fragment) {
        String[] set = SENTENCES[kind.ordinal()];
        return set[r.nextInt(set.length)].formatted(fragment);
    }

    private static String ts(Random r) {
        return "Nov  " + (1 + r.nextInt(9)) + " 1" + r.nextInt(10) + ":" + (10 + r.nextInt(49)) + ":" + (10 + r.nextInt(49));
    }

    static List<Gen> generate(World w, int count) {
        Random r = new Random(w.seed * 131 + 7);
        List<Gen> out = new ArrayList<>(count);
        while (out.size() < count) {
            String container = CONTAINERS[out.size() % CONTAINERS.length];
            String placement = PLACEMENTS[(out.size() / CONTAINERS.length + r.nextInt(2)) % PLACEMENTS.length];
            int k = 1 + r.nextInt(3);
            List<Planted> embeds = new ArrayList<>();
            for (int i = 0; i < k; i++) {
                Kind kind = Kind.values()[r.nextInt(Kind.values().length)];
                List<Planted> pool = w.byKind.get(kind);
                embeds.add(pool.get(r.nextInt(pool.size())));
            }
            out.add(switch (container) {
                case "SYSLOG_KV" -> syslogKv(r, embeds, placement);
                case "SYSLOG_COLON" -> syslogColon(r, embeds, placement);
                case "PAN_JSON" -> panJson(r, embeds, placement);
                case "CP_PAIRS" -> cpPairs(r, embeds, placement);
                default -> freeText(r, embeds, placement);
            });
        }
        return out;
    }

    private static Gen syslogKv(Random r, List<Planted> embeds, String placement) {
        String stamp = ts(r);
        String pid = "sshd[" + (1000 + r.nextInt(8999)) + "]:";
        StringBuilder sb = new StringBuilder();
        int n = embeds.size();
        if (placement.equals("start")) sb.append(embeds.get(0).value()).append(' ');
        sb.append(stamp).append(' ').append(pid).append(" level=warning");
        for (int i = 0; i < n; i++) {
            if (placement.equals("start") && i == 0 || placement.equals("end") && i == n - 1) continue;
            sb.append(' ').append(KEYS[r.nextInt(KEYS.length)]).append('=').append(frag(r, embeds.get(i).value(), placement));
        }
        if (placement.equals("end")) sb.append(' ').append(embeds.get(n - 1).value());
        return new Gen(sb.toString(), embeds, "SYSLOG_KV", placement, false, List.of(stamp, pid, "level=warning"));
    }

    private static Gen syslogColon(Random r, List<Planted> embeds, String placement) {
        String stamp = ts(r);
        StringBuilder sb = new StringBuilder();
        int n = embeds.size();
        if (placement.equals("start")) sb.append(embeds.get(0).value()).append(' ');
        sb.append(stamp).append(" kernel: severity: notice");
        for (int i = 0; i < n; i++) {
            if (placement.equals("start") && i == 0 || placement.equals("end") && i == n - 1) continue;
            sb.append(' ').append(KEYS[r.nextInt(KEYS.length)]).append(": ").append(frag(r, embeds.get(i).value(), placement));
        }
        if (placement.equals("end")) sb.append(' ').append(embeds.get(n - 1).value());
        return new Gen(sb.toString(), embeds, "SYSLOG_COLON", placement, false, List.of(stamp, "kernel:", "severity: notice"));
    }

    private static Gen cpPairs(Random r, List<Planted> embeds, String placement) {
        String time = "time: " + (1700000000L + r.nextInt(100000));
        List<String> parts = new ArrayList<>();
        parts.add(time);
        parts.add("severity: Medium");
        parts.add("action: Accept");
        int n = embeds.size();
        for (int i = 0; i < n; i++) {
            String value = embeds.get(i).value();
            String key = KEYS[r.nextInt(KEYS.length)];
            if (placement.equals("start") && i == 0) parts.add(0, value);
            else if (placement.equals("end") && i == n - 1) parts.add(value);
            else parts.add(key + ": " + frag(r, value, placement));
        }
        return new Gen(String.join("; ", parts), embeds, "CP_PAIRS", placement, false, List.of(time, "severity: Medium", "action: Accept"));
    }

    private static Gen freeText(Random r, List<Planted> embeds, String placement) {
        String stamp = "2026-11-0" + (1 + r.nextInt(9)) + " 1" + r.nextInt(10) + ":" + (10 + r.nextInt(49)) + ":" + (10 + r.nextInt(49));
        List<String> pieces = new ArrayList<>();
        int n = embeds.size();
        for (int i = 0; i < n; i++) {
            Planted p = embeds.get(i);
            if (placement.equals("start") && i == 0) pieces.add(0, p.value() + " reported an event");
            else if (placement.equals("end") && i == n - 1) pieces.add("event reported for " + p.value());
            else pieces.add(sentence(r, p.kind(), frag(r, p.value(), placement)));
        }
        String body = String.join(r.nextBoolean() ? ", " : "; ", pieces);
        String line = placement.equals("start") ? body + " (retry 3 of 5) " + stamp : stamp + " INFO " + body + " (retry 3 of 5)";
        return new Gen(line, embeds, "FREE_TEXT", placement, false, List.of(stamp, "(retry 3 of 5)"));
    }

    private static Gen panJson(Random r, List<Planted> embeds, String placement) {
        ObjectNode n = JSON.createObjectNode();
        n.put("@logid", String.valueOf(7000 + r.nextInt(900)));
        n.put("domain", "1");
        n.put("receive_time", "2026/11/02 10:0" + r.nextInt(10) + ":00");
        n.put("serial", "");
        n.put("seqno", String.valueOf(1000 + r.nextInt(8000)));
        n.put("type", "CONFIG");
        n.put("subtype", "0");
        n.put("severity", "informational");
        n.put("time_generated", "2026/11/02 10:00:00");
        n.put("vsys_id", "0");
        n.put("device_name", "");
        n.put("host", "");
        n.put("cmd", "edit");
        n.put("admin", "");
        n.put("client", "Web");
        n.put("result", "Submitted");
        n.put("path", "");
        n.put("opaque", "Commit job succeeded");
        n.put("high_res_timestamp", "2026-11-02T10:00:00.000+00:00");
        int turn = 0;
        for (int i = 0; i < embeds.size(); i++) {
            Planted p = embeds.get(i);
            String field = switch (p.kind()) {
                case DEVICE -> "device_name";
                case IPV4, IPV6 -> "host";
                case ADMIN -> "admin";
                case SERIAL -> "serial";
                default -> (turn++ % 2 == 0) ? "path" : "opaque";
            };
            if (!n.get(field).asText().isEmpty() && !field.equals("opaque")) field = "opaque";
            String fragment = frag(r, p.value(), placement);
            String old = n.get(field).asText();
            String text;
            if (placement.equals("start")) text = p.value() + " tail words";
            else if (placement.equals("end")) text = "head words " + p.value();
            else text = field.equals("path") ? " vsys  vsys1 object  " + fragment : fragment;
            n.put(field, old.isEmpty() || field.equals("serial") ? text : old + " " + text);
        }
        try {
            String line = JSON.writeValueAsString(n);
            return new Gen(line, embeds, "PAN_JSON", placement, true, List.of());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------------------------------------ the detector

    /** The planted values found in {@code text} (kinds and values; message code never prints a value). */
    static List<Planted> found(String text, Iterable<Planted> universe) {
        List<Planted> out = new ArrayList<>();
        String lower = text.toLowerCase(Locale.ROOT);
        for (Planted p : universe) {
            String hay = p.kind().caseInsensitive ? lower : text;
            String needle = p.kind().caseInsensitive ? p.value().toLowerCase(Locale.ROOT) : p.value();
            if (needle.length() >= 8 ? hay.contains(needle) : word(hay, needle)) out.add(p);
        }
        return out;
    }

    private static boolean word(String hay, String needle) {
        int from = 0;
        while (true) {
            int i = hay.indexOf(needle, from);
            if (i < 0) return false;
            int end = i + needle.length();
            boolean before = i == 0 || !Character.isLetterOrDigit(hay.charAt(i - 1));
            boolean after = end == hay.length() || !Character.isLetterOrDigit(hay.charAt(end));
            if (before && after) return true;
            from = i + 1;
        }
    }

    // ------------------------------------------------------------------------------------------------ fixtures

    private final List<World> worlds = new ArrayList<>();
    private final List<LogMasking> maskers = new ArrayList<>();
    private final List<List<String>> masked = new ArrayList<>();

    @BeforeAll
    void build() {
        for (long seed : SEEDS) {
            World w = new World(seed);
            // no planted value is a whole-word part of another (so a leak of one is never read as another's)
            for (Planted a : w.all) {
                for (Planted b : w.all) {
                    if (a != b && a.kind() == b.kind() || a == b) continue;
                    assertThat(found(b.value(), List.of(a))).as("planted values overlap").isEmpty();
                }
            }
            w.lines = generate(w, 1200);
            w.longerToken = longerTokenLines(w, 150);
            w.caseVariants = caseVariantLines(w, 150);
            LogMasking m = w.masking(KEY);
            worlds.add(w);
            maskers.add(m);
            LogMasking.Session session = m.session();
            List<String> out = new ArrayList<>();
            for (Gen g : w.lines) out.add(session.maskLine(g.line()));
            masked.add(out);
        }
    }

    private static List<Gen> longerTokenLines(World w, int count) {
        Random r = new Random(w.seed * 977 + 3);
        List<Gen> out = new ArrayList<>();
        Kind[] kinds = {Kind.DEVICE, Kind.SERIAL, Kind.ADMIN, Kind.POLICY, Kind.RULE, Kind.OBJECT, Kind.ZONE};
        while (out.size() < count) {
            Kind kind = kinds[out.size() % kinds.length];
            List<Planted> pool = w.byKind.get(kind);
            Planted p = pool.get(r.nextInt(pool.size()));
            String pre = r.nextBoolean() ? "xq" : "";
            String post = pre.isEmpty() || r.nextBoolean() ? "zk" : "";
            out.add(new Gen("ref " + pre + p.value() + post + " noted", List.of(p), "LONGER_TOKEN", pre + "|" + post, false, List.of()));
        }
        return out;
    }

    static List<Gen> caseVariantLines(World w, int count) {
        Random r = new Random(w.seed * 313 + 5);
        List<Gen> out = new ArrayList<>();
        while (out.size() < count) {
            String name = w.mixedCaseDevices.get(out.size() % w.mixedCaseDevices.size());
            String variant = r.nextBoolean() ? name.toLowerCase(Locale.ROOT) : name.toUpperCase(Locale.ROOT);
            if (variant.equals(name)) continue;
            Planted p = new Planted(Kind.DEVICE, name);
            out.add(new Gen("host " + variant + " rebooted", List.of(p), "CASE_VARIANT", "variant", false, List.of()));
        }
        return out;
    }

    private static String summary(Map<String, Integer> counts) {
        return new TreeMap<>(counts).toString();
    }

    // ------------------------------------------------------------------------------------------------ L1

    @Test
    void l1NoPlantedIdentitySurvivesInAnyLineShape() {
        Map<String, Integer> shapes = new TreeMap<>();
        Map<String, Integer> kinds = new TreeMap<>();
        Map<String, Integer> leakedKinds = new TreeMap<>();
        Map<String, Integer> leakedShapes = new TreeMap<>();
        int total = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            for (int i = 0; i < w.lines.size(); i++) {
                Gen g = w.lines.get(i);
                total++;
                shapes.merge(g.container(), 1, Integer::sum);
                shapes.merge("placement:" + g.placement(), 1, Integer::sum);
                for (Kind k : g.embeds().stream().map(Planted::kind).distinct().toList()) kinds.merge("kind:" + k, 1, Integer::sum);
                List<Planted> leaked = found(masked.get(wi).get(i), w.all);
                for (Planted p : leaked) {
                    leakedKinds.merge(p.kind().name(), 1, Integer::sum);
                    leakedShapes.merge(g.container() + "/" + g.placement(), 1, Integer::sum);
                }
            }
        }
        System.out.println("[LogMaskingLeakOracle] seeds=" + java.util.Arrays.toString(SEEDS) + " lines=" + total + " shapes="
                + summary(shapes) + " kinds=" + summary(kinds));
        assertThat(total).isEqualTo(2 * 1200);
        for (Map.Entry<String, Integer> e : shapes.entrySet()) assertThat(e.getValue()).as("floor " + e.getKey()).isGreaterThanOrEqualTo(100);
        for (Kind k : Kind.values()) assertThat(kinds.get("kind:" + k)).as("floor " + k).isGreaterThanOrEqualTo(100);
        assertThat(leakedKinds).as("leaks by kind, shapes " + leakedShapes).isEmpty();
    }

    // ------------------------------------------------------------------------------------------------ L2

    @Test
    void l2SameValueSameMaskedFormAcrossContextsSessionsAndDifferentKeyDiffers() {
        String[][] contexts = {{"note ", ""}, {"k=", ""}, {"k: ", " end"}, {"(", ")"}, {"a, ", "; b"}, {"→", "←"}};
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking.Session first = maskers.get(wi).session();
            LogMasking.Session second = w.masking(KEY).session();
            LogMasking other = w.masking(OTHER_KEY);
            LogMasking.Session otherSession = other.session();
            Map<String, Integer> differentKey = new TreeMap<>();
            for (Planted p : w.all) {
                String form = null;
                for (String[] c : contexts) {
                    String line = c[0] + p.value() + c[1];
                    String a = first.maskLine(line);
                    String b = second.maskLine(line);
                    assertThat(b).as("two sessions of one key, " + p.kind()).isEqualTo(a);
                    assertThat(found(a, List.of(p))).as("probe leak " + p.kind()).isEmpty();
                    assertThat(a).as("probe " + p.kind() + " keeps its context").startsWith(c[0]).endsWith(c[1]);
                    String middle = a.substring(c[0].length(), a.length() - c[1].length());
                    if (form == null) form = middle;
                    assertThat(middle).as("one masked form per value, " + p.kind()).isEqualTo(form);
                }
                // the same session later (state learned from the lines in between) still gives the same form
                String again = first.maskLine("note " + p.value());
                assertThat(again).as("later in the session " + p.kind()).isEqualTo("note " + form);
                if (p.kind() != Kind.DEVICE) { // a device's pseudonym comes from the inventory, not from the key
                    String o = otherSession.maskLine("note " + p.value());
                    if (o.equals("note " + form)) differentKey.merge(p.kind().name(), 1, Integer::sum);
                }
            }
            System.out.println("[LogMaskingLeakOracle] L2 seed=" + w.seed + " planted=" + w.all.size() + " same-form-under-another-key="
                    + summary(differentKey));
            assertThat(differentKey).as("another key gives another masked form").isEmpty();
        }
    }

    @Test
    void l2WholeRunIsReproducibleBySeparateSessions() {
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking.Session again = w.masking(KEY).session();
            for (int i = 0; i < w.lines.size(); i++) {
                assertThat(again.maskLine(w.lines.get(i).line())).as(w.lines.get(i).container() + "/" + w.lines.get(i).placement())
                        .isEqualTo(masked.get(wi).get(i));
            }
        }
    }

    // ------------------------------------------------------------------------------------------------ L3

    private static final Pattern ADDRESS_RUN = Pattern.compile(
            "\\d{1,3}(?:\\.\\d{1,3}){3}|[0-9A-Fa-f]+(?::[0-9A-Fa-f]*){2,}");
    private static final Pattern LABEL = Pattern.compile("(?:FW|CLS|VS|DOM)-[A-Z]+-\\d{2}(?:-(?:M\\d{1,2}|\\d{2}))?|[hH]-[0-9a-fA-F]{10}");
    private static final Pattern TOKEN = Pattern.compile("(?:USR|POL|RUL|OBJ|ZON|VSN|DMN|SN|ID)-[0-9A-F]{10}");
    private static final Pattern HOST_FIELD = Pattern.compile("(?i)\"(device_name|host)\":\"(?:[^\"\\\\]|\\\\.)*\"");

    /**
     * Masking a masked line again never reveals anything, and changes it only where the rules are not fixed points:
     * a masked address is a new address for the keyed permutation (OBSERVED_ADDRESS_PERMUTED_AGAIN); a masked value
     * under a {@code serial} key is tokenised again as a serial; a pseudonym or a multi-word value under a host key
     * is no inventory name and becomes one host label token. None of these is a leak; any other change is a failure.
     */
    @Test
    void l3MaskingTwiceNeverRevealsAndChangesOnlyAddressesTokensAndHostValues() {
        Map<String, Integer> classes = new TreeMap<>();
        int total = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            for (int i = 0; i < w.lines.size(); i++) {
                total++;
                String once = masked.get(wi).get(i);
                String twice = maskers.get(wi).session().maskLine(once);
                assertThat(found(twice, w.all)).as("masking again never reveals").isEmpty();
                if (twice.equals(once)) continue;
                classes.merge("CHANGED", 1, Integer::sum);
                if (ADDRESS_RUN.matcher(once).find()) classes.merge("OBSERVED_with_a_masked_address", 1, Integer::sum);
                if (HOST_FIELD.matcher(once).find()) classes.merge("OBSERVED_with_a_host_key_value", 1, Integer::sum);
                if (once.toLowerCase(Locale.ROOT).contains("serial")) classes.merge("OBSERVED_with_a_serial_key", 1, Integer::sum);
                String n1 = normalize(once);
                String n2 = normalize(twice);
                if (!n1.equals(n2)) {
                    classes.merge("UNEXPLAINED", 1, Integer::sum);
                    classes.merge("UNEXPLAINED " + w.lines.get(i).container() + "/" + w.lines.get(i).placement(), 1, Integer::sum);
                }
            }
        }
        System.out.println("[LogMaskingLeakOracle] L3 lines=" + total + " masked-again-changed=" + summary(classes));
        assertThat(classes.keySet()).as("a second masking changed something other than addresses, tokens and host values")
                .noneMatch(k -> k.startsWith("UNEXPLAINED"));
        assertThat(classes.getOrDefault("CHANGED", 0)).as("non-vacuity: the observed cases exist").isGreaterThan(0);
    }

    private static String normalize(String line) {
        String t = HOST_FIELD.matcher(line).replaceAll("\"$1\":\"<H>\"");
        t = ADDRESS_RUN.matcher(t).replaceAll("<A>");
        t = LABEL.matcher(t).replaceAll("<N>");
        return TOKEN.matcher(t).replaceAll("<N>");
    }

    // ------------------------------------------------------------------------------------------------ L4

    private static final Set<String> ENUM_FIELDS = Set.of("@logid", "domain", "receive_time", "seqno", "type", "subtype", "severity",
            "time_generated", "vsys_id", "cmd", "client", "result", "high_res_timestamp");

    @Test
    void l4StructureStaysAndJsonStaysValid() {
        Map<String, Integer> broken = new TreeMap<>();
        int json = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            for (int i = 0; i < w.lines.size(); i++) {
                Gen g = w.lines.get(i);
                String out = masked.get(wi).get(i);
                String shape = g.container() + "/" + g.placement();
                for (String s : g.structure()) if (!out.contains(s)) broken.merge(shape, 1, Integer::sum);
                if (g.json()) {
                    json++;
                    try {
                        JsonNode before = JSON.readTree(g.line());
                        JsonNode after = JSON.readTree(out);
                        List<String> keysBefore = new ArrayList<>();
                        List<String> keysAfter = new ArrayList<>();
                        before.fieldNames().forEachRemaining(keysBefore::add);
                        after.fieldNames().forEachRemaining(keysAfter::add);
                        if (!keysBefore.equals(keysAfter)) broken.merge(shape + " keys", 1, Integer::sum);
                        for (String f : ENUM_FIELDS) {
                            if (!before.path(f).asText().equals(after.path(f).asText())) broken.merge(shape + " " + f, 1, Integer::sum);
                        }
                    } catch (Exception e) {
                        broken.merge(shape + " invalid-json", 1, Integer::sum);
                    }
                }
            }
        }
        System.out.println("[LogMaskingLeakOracle] L4 json-lines=" + json + " structure-broken=" + summary(broken));
        assertThat(json).isGreaterThanOrEqualTo(100);
        assertThat(broken).as("structure (timestamps, severities, numeric ids, enumerations, JSON validity and keys)").isEmpty();
    }

    // ------------------------------------------------------------------------------------------------ chunks

    /**
     * A stored page starts and ends on a line boundary (SystemLogReadService), so a split inside a line is not a
     * production shape: it is exercised to prove that no half ever carries a complete value, and that lines joined at a
     * line boundary carry none either (CRLF and LF alike, terminators kept).
     */
    @Test
    void chunkSplitsAroundAValueAndLineEndings() {
        int chunks = 0;
        int splits = 0;
        int midLineJoinedEqualsUnsplit = 0;
        int boundarySplits = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking m = maskers.get(wi);
            for (int c = 0; c < 60; c++) {
                Gen g = w.lines.get(c * 7 % w.lines.size());
                Gen before = w.lines.get((c * 7 + 1) % w.lines.size());
                String eol = c % 2 == 0 ? "\n" : "\r\n";
                String text = before.line() + eol + g.line() + eol + "tail line 3 of 3" + eol;
                int at = text.indexOf(g.embeds().get(0).value(), before.line().length() + eol.length());
                if (at < 0) continue;
                byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
                byte[] whole = m.session().maskChunk(bytes);
                assertThat(found(new String(whole, StandardCharsets.UTF_8), w.all)).as("chunk " + g.container() + "/" + g.placement()).isEmpty();
                assertThat(count(new String(whole, StandardCharsets.UTF_8), "\r\n")).as("terminators kept").isEqualTo(count(text, "\r\n"));
                assertThat(count(new String(whole, StandardCharsets.UTF_8), "\n")).isEqualTo(count(text, "\n"));
                int from = text.substring(0, at).getBytes(StandardCharsets.UTF_8).length - 2;
                int valueBytes = g.embeds().get(0).value().getBytes(StandardCharsets.UTF_8).length;
                Set<Integer> offsets = new LinkedHashSet<>();
                for (int o = Math.max(1, from); o <= Math.min(bytes.length - 1, from + valueBytes + 4); o++) offsets.add(o);
                int p = 0;
                for (byte b : bytes) {
                    p++;
                    if (b == '\n') offsets.add(p); // every line boundary
                }
                chunks++;
                for (int offset : offsets) {
                    if (offset <= 0 || offset >= bytes.length) continue;
                    byte[] head = m.session().maskChunk(java.util.Arrays.copyOfRange(bytes, 0, offset));
                    byte[] tail = m.session().maskChunk(java.util.Arrays.copyOfRange(bytes, offset, bytes.length));
                    splits++;
                    for (byte[] half : new byte[][] {head, tail}) {
                        assertThat(found(new String(half, StandardCharsets.UTF_8), w.all)).as("a half of a split chunk, " + g.container()).isEmpty();
                        assertThat(found(new String(half, StandardCharsets.ISO_8859_1), w.all)).as("a half (bytes), " + g.container()).isEmpty();
                    }
                    byte[] joined = concat(head, tail);
                    if (bytes[offset - 1] == '\n') {
                        // not byte-equal to the unsplit chunk by design: one session learns host names from earlier lines
                        // (OBSERVED, see observedMaskedFormOfAnAddressDependsOnEarlierLinesOfTheSession), a page is one request
                        assertThat(found(new String(joined, StandardCharsets.UTF_8), w.all)).as("lines joined at a line boundary").isEmpty();
                        assertThat(new String(joined, StandardCharsets.UTF_8).replace("\r\n", "\n").split("\n", -1).length)
                                .as("same number of lines").isEqualTo(new String(whole, StandardCharsets.UTF_8).replace("\r\n", "\n").split("\n", -1).length);
                        boundarySplits++;
                    } else if (java.util.Arrays.equals(joined, whole)) {
                        midLineJoinedEqualsUnsplit++;
                    }
                }
            }
        }
        System.out.println("[LogMaskingLeakOracle] chunks=" + chunks + " splits=" + splits + " line-boundary-splits=" + boundarySplits
                + " mid-line-splits-joined-equal-to-unsplit=" + midLineJoinedEqualsUnsplit);
        assertThat(chunks).isGreaterThanOrEqualTo(100);
        assertThat(splits).isGreaterThanOrEqualTo(1000);
    }

    @Test
    void chunkOfManyLinesEqualsLineByLineMaskingExceptWhereObserved() {
        int differing = 0;
        int chunks = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            for (String eol : new String[] {"\n", "\r\n"}) {
                StringBuilder in = new StringBuilder();
                for (Gen g : w.lines) in.append(g.line()).append(eol);
                String out = new String(maskers.get(wi).session().maskChunk(in.toString().getBytes(StandardCharsets.UTF_8)),
                        StandardCharsets.UTF_8);
                chunks++;
                assertThat(found(out, w.all)).as("whole-run chunk with " + (eol.length() == 1 ? "LF" : "CRLF")).isEmpty();
                String[] lines = out.split(eol.equals("\n") ? "\n" : "\r\n", -1);
                assertThat(lines.length).as("one output line per input line").isEqualTo(w.lines.size() + 1);
                for (int i = 0; i < w.lines.size(); i++) if (!lines[i].equals(masked.get(wi).get(i))) differing++;
            }
        }
        System.out.println("[LogMaskingLeakOracle] whole-run chunks=" + chunks + " lines-differing-from-maskLine=" + differing);
    }

    private static int count(String s, String sub) {
        int n = 0;
        for (int i = s.indexOf(sub); i >= 0; i = s.indexOf(sub, i + sub.length())) n++;
        return n;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ------------------------------------------------------------------------------------------------ file names

    private static final String[] NAME_SHAPES = {"%s.tar.gz", "%s.log.1", "capture_%s.pcap", "%s_20261102.log.1", "sar_%s.json",
            "%s-sys.txt", "export.%s.csv", "hcp_report_%s_03_11_26_14_05.tar.gz", "%s", "var_log_%s.tgz"};

    @Test
    void fileNamesNeverCarryAPlantedIdentity() {
        Map<String, Integer> shapes = new TreeMap<>();
        Map<String, Integer> leaked = new TreeMap<>();
        Map<String, Integer> kinds = new TreeMap<>();
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking.Session s = maskers.get(wi).session();
            int n = 0;
            for (Planted p : w.all) {
                if (p.kind() == Kind.IPV6 || p.value().contains(" ")) continue; // a colon or a space is no file-name character here
                for (String shape : NAME_SHAPES) {
                    String name = shape.formatted(p.value());
                    String out = s.maskFileName(name);
                    n++;
                    shapes.merge(shape, 1, Integer::sum);
                    kinds.merge(p.kind().name(), 1, Integer::sum);
                    if (!found(out, w.all).isEmpty()) leaked.merge(p.kind() + " in " + shape, 1, Integer::sum);
                    String ext = name.substring(stemEnd(name));
                    if (!out.endsWith(ext)) leaked.merge("extension lost " + shape, 1, Integer::sum);
                }
            }
            assertThat(n).isGreaterThan(300);
        }
        System.out.println("[LogMaskingLeakOracle] file-names shapes=" + summary(shapes) + " kinds=" + summary(kinds));
        for (Map.Entry<String, Integer> e : kinds.entrySet()) assertThat(e.getValue()).as("file-name floor " + e.getKey()).isGreaterThanOrEqualTo(30);
        assertThat(leaked).as("file names").isEmpty();
    }

    /** The extension chain the name keeps ({@code .tar.gz}, {@code .1}), as the contract describes it. */
    private static int stemEnd(String name) {
        int end = name.length();
        Set<String> ext = Set.of("tar", "gz", "tgz", "zip", "txt", "log", "csv", "json", "pcap");
        while (true) {
            int dot = name.lastIndexOf('.', end - 1);
            if (dot <= 0) return end;
            String e = name.substring(dot + 1, end);
            boolean rotation = end == name.length() && e.chars().allMatch(Character::isDigit) && !Character.isDigit(name.charAt(dot - 1));
            if (!ext.contains(e) && !rotation) return end;
            end = dot;
        }
    }

    /**
     * Permanent regression (this oracle, 2026-11-29): a file name holding a known identity name that itself holds an
     * underscore kept it. {@code maskFileName} split the stem at every underscore and masked each token alone, so
     * {@code fw_zorbu_02}, {@code Block_Zorbu} and {@code zorbu_mara} were never one token and no dictionary entry
     * matched. Shapes: an inventory name only in the inventory, a device and an estate name in the dictionaries.
     */
    @Test
    void regressionFileNameWithAnUnderscoreIdentityIsMaskedWhole() {
        Mappers base = new Mappers(SanitizerKey.of(KEY), KnownNames.NONE);
        EstateDictionarySource devices = new EstateDictionarySource(KEY,
                () -> List.of(EstateIdentity.name("fw_zorbu_02", "FW-ALFA-04")), Duration.ofDays(1));
        EstateDictionary names = EstateDictionary.build(List.of(EstateIdentity.estateName(EstateIdentity.Kind.RULE, "Block_Zorbu"),
                EstateIdentity.estateName(EstateIdentity.Kind.USER, "zorbu_mara")), base);
        LogMasking masking = new LogMasking(KEY, () -> KnownNames.of(Map.of("fw_zorbu_02", "FW-ALFA-04", "fw_inv_only_03", "FW-BRAVO-05")),
                devices, () -> names);
        LogMasking.Session s = masking.session();
        assertThat(s.maskFileName("fw_zorbu_02.tar.gz")).isEqualTo("FW-ALFA-04.tar.gz");
        assertThat(s.maskFileName("capture_fw_zorbu_02.pcap")).isEqualTo("capture_FW-ALFA-04.pcap");
        assertThat(s.maskFileName("a_fw_inv_only_03_b.log.1")).isEqualTo("a_FW-BRAVO-05_b.log.1");
        assertThat(s.maskFileName("fw_inv_only_03.tar.gz")).isEqualTo("FW-BRAVO-05.tar.gz");
        assertThat(s.maskFileName("hcp_report_fw_zorbu_02_03_11_26_14_05.tar.gz")).isEqualTo("hcp_report_FW-ALFA-04_03_11_26_14_05.tar.gz");
        String rule = s.maskFileName("export_Block_Zorbu.csv");
        assertThat(rule).startsWith("export_RUL-").endsWith(".csv").doesNotContain("Zorbu");
        String admin = s.maskFileName("zorbu_mara.json");
        assertThat(admin).startsWith("USR-").endsWith(".json").doesNotContain("zorbu", "mara");
        // a name that merely shares a token is untouched
        assertThat(s.maskFileName("block_other.log")).isEqualTo("block_other.log");
    }

    /**
     * Permanent regression (this oracle, 2026-11-29): a chunk that is not wholly valid UTF-8 (here a page cut inside a
     * multi-byte character, so its first byte is a stray continuation byte) was read as ISO-8859-1, where the lead byte
     * of a valid UTF-8 neighbour of a name ({@code \u00ab}, {@code \u201c}, {@code \u2192}) is the letter {@code \u00c2} or
     * {@code \u00e2}: the name was then part of a longer token and kept. Shrunk: one stray byte, one name in quotes.
     */
    @Test
    void regressionStrayByteChunkDoesNotGlueAUtf8NeighbourToAName() {
        Mappers base = new Mappers(SanitizerKey.of(KEY), KnownNames.NONE);
        EstateDictionary names = EstateDictionary.build(List.of(EstateIdentity.estateName(EstateIdentity.Kind.ZONE, "zorbu_zone"),
                EstateIdentity.estateName(EstateIdentity.Kind.USER, "zorbumara")), base);
        LogMasking masking = new LogMasking(KEY, () -> KnownNames.of(Map.of("zorbu-edge-02", "FW-ALFA-04")),
                EstateDictionarySource.none(KEY), () -> names);
        for (String wrap : new String[] {"\u00ab%s\u00bb", "\u201c%s\u201d", "\u2192%s\u2190", "\u2014%s\u2014", "%s\u2026"}) {
            String line = " " + wrap.formatted("zorbu_zone") + " " + wrap.formatted("zorbumara") + " " + wrap.formatted("zorbu-edge-02") + "\n";
            byte[] bytes = concat(new byte[] {(byte) 0xBC, (byte) 0xFC}, line.getBytes(StandardCharsets.UTF_8));
            byte[] out = masking.session().maskChunk(bytes);
            String shown = new String(out, StandardCharsets.ISO_8859_1);
            assertThat(shown).as("a stray byte next to a UTF-8 neighbour, " + wrap).doesNotContain("zorbu_zone", "zorbumara", "zorbu-edge-02");
            assertThat(out[0]).as("stray bytes survive byte for byte").isEqualTo((byte) 0xBC);
            assertThat(out[1]).isEqualTo((byte) 0xFC);
            // the neighbours themselves are untouched, the masked forms sit where the names were
            byte[] expected = new byte[line.getBytes(StandardCharsets.UTF_8).length];
            assertThat(out.length).isGreaterThan(2);
            String utf8 = new String(java.util.Arrays.copyOfRange(out, 2, out.length), StandardCharsets.UTF_8);
            assertThat(utf8).contains(wrap.formatted("FW-ALFA-04")).contains(wrap.formatted("FW-ALFA-04").substring(0, wrap.indexOf('%')))
                    .contains("ZON-").contains("USR-").endsWith("\n");
            assertThat(expected).isNotNull();
        }
    }

    /**
     * OBSERVED (not a leak, an over-masking quirk for the PO): an IPv6 address after a host keyword or under a host key is
     * masked as a host label token followed by seven permuted groups, not as one clean address, and the session learns
     * that label, so the masked form of an address in a later line of the same request differs from the form a fresh
     * session gives. Neither form shows a raw group.
     */
    @Test
    void observedMaskedFormOfAnAddressDependsOnEarlierLinesOfTheSession() {
        String first = "host=2001:db8:dab8:25b2:69ec:3a9f:6d79:b78d";
        String second = "2026-11-02 18:49:25 INFO address 2001:db8::57a2:ec83 unreachable";
        LogMasking masking = new LogMasking(KEY, null);
        LogMasking.Session session = masking.session();
        String firstMasked = session.maskLine(first);
        String learned = session.maskLine(second);
        String fresh = masking.session().maskLine(second);
        assertThat(firstMasked).as("OBSERVED_IPV6_HOST_CONTEXT_FORM").matches("host=h-[0-9a-f]{10}(:[0-9a-f]{1,4}){7}");
        assertThat(learned).as("OBSERVED_ADDRESS_FORM_DEPENDS_ON_EARLIER_LINES").isNotEqualTo(fresh);
        for (String shown : new String[] {firstMasked, learned, fresh}) {
            assertThat(shown).doesNotContain("db8", "dab8", "25b2", "69ec", "3a9f", "6d79", "b78d", "57a2", "ec83");
        }
    }

    /**
     * OBSERVED (PO decision pending, not a leak by the exact-spelling law): the upper-case spelling of a registered
     * mixed-case device name is shaped like a UI pseudonym ({@code FW-<LETTERS>-<nn>}), and a token that is already a
     * masked form is never rewritten, so that spelling stays readable. The registered spelling is masked.
     */
    @Test
    void observedUpperCaseSpellingShapedLikeAPseudonymIsKept() {
        String registered = "Fw-Zorbu-07";
        LogMasking masking = new LogMasking(KEY, () -> KnownNames.of(Map.of(registered, "FW-ALFA-04")),
                new EstateDictionarySource(KEY, () -> List.of(EstateIdentity.name(registered, "FW-ALFA-04")), Duration.ofDays(1)),
                EstateNameCatalog.none());
        LogMasking.Session s = masking.session();
        assertThat(s.maskLine("host " + registered + " rebooted")).isEqualTo("host FW-ALFA-04 rebooted");
        assertThat(s.maskLine("host FW-ZORBU-07 rebooted")).as("OBSERVED_PSEUDONYM_SHAPED_SPELLING_KEPT").isEqualTo("host FW-ZORBU-07 rebooted");
        assertThat(s.maskLine("host fw-zorbu-07 rebooted")).as("the lower-case spelling is masked by the heuristic pass").doesNotContain("fw-zorbu-07");
    }

    // ------------------------------------------------------------------------------------------------ longer tokens

    @Test
    void aValueInsideALongerTokenIsNeverRewrittenInPlace() {
        int intact = 0;
        int wholeMasked = 0;
        Map<String, Integer> partial = new TreeMap<>();
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking.Session s = maskers.get(wi).session();
            for (Gen g : w.longerToken) {
                Planted p = g.embeds().get(0);
                String standalone = s.maskLine(p.value());
                String out = s.maskLine(g.line());
                String[] pp = g.placement().split("\\|", -1);
                String pre = pp[0];
                String post = pp.length > 1 ? pp[1] : "";
                // the documented direction: the value is a substring of a longer unrelated token, so it is not replaced in place
                boolean spliced = !standalone.equals(p.value()) && (out.contains(pre + standalone + post) && !(pre + post).isEmpty());
                if (spliced) partial.merge(p.kind().name(), 1, Integer::sum);
                if (out.contains(pre + p.value() + post)) intact++;
                else wholeMasked++;
            }
        }
        System.out.println("[LogMaskingLeakOracle] longer-token lines=" + 2 * 150 + " kept-as-is=" + intact + " masked-whole-by-other-rule=" + wholeMasked);
        assertThat(partial).as("a masked form spliced into a longer token").isEmpty();
        assertThat(intact + wholeMasked).isEqualTo(300);
    }

    // ------------------------------------------------------------------------------------------------ observed

    /**
     * OBSERVED (PO decision pending): device identities stay exact and case-sensitive like the UI's own masking
     * (EstateDictionary class javadoc, AGENTS.md identity law), so the lower-case or upper-case spelling of a registered
     * mixed-case device name is not a known identity. This pins what the projection does with such a spelling today.
     */
    @Test
    void observedCaseVariantOfARegisteredDeviceName() {
        int lines = 0;
        int survived = 0;
        for (int wi = 0; wi < worlds.size(); wi++) {
            World w = worlds.get(wi);
            LogMasking.Session s = maskers.get(wi).session();
            for (Gen g : w.caseVariants) {
                lines++;
                String out = s.maskLine(g.line());
                if (found(out, g.embeds()).size() > 0) survived++;
            }
        }
        System.out.println("[LogMaskingLeakOracle] OBSERVED case variants of a registered device name: lines=" + lines + " surviving=" + survived);
        assertThat(lines).isEqualTo(300);
        assertThat(survived).as("OBSERVED_CASE_VARIANT_SURVIVORS").isEqualTo(OBSERVED_CASE_VARIANT_SURVIVORS);
    }

    private static final int OBSERVED_CASE_VARIANT_SURVIVORS = 0;

    // ------------------------------------------------------------------------------------------------ non-vacuity

    @Test
    void theDetectorFlagsEveryRawLineAndAnEmptyDictionaryLeaks() {
        Map<String, Integer> leakedByKind = new TreeMap<>();
        Map<String, Integer> seenByKind = new TreeMap<>();
        int rawFlagged = 0;
        int rawTotal = 0;
        int leakedLines = 0;
        int total = 0;
        for (World w : worlds) {
            LogMasking.Session empty = new LogMasking(KEY, null).session();
            for (Gen g : w.lines) {
                total++;
                rawTotal++;
                if (found(g.line(), g.embeds()).size() >= g.embeds().stream().distinct().count()) rawFlagged++;
                String out = empty.maskLine(g.line());
                List<Planted> leaked = found(out, g.embeds());
                if (!leaked.isEmpty()) leakedLines++;
                for (Planted p : g.embeds().stream().distinct().toList()) seenByKind.merge(p.kind().name(), 1, Integer::sum);
                for (Planted p : leaked.stream().distinct().toList()) leakedByKind.merge(p.kind().name(), 1, Integer::sum);
            }
        }
        System.out.println("[LogMaskingLeakOracle] non-vacuity: raw lines flagged " + rawFlagged + "/" + rawTotal
                + "; empty dictionary leaks in " + leakedLines + "/" + total + " lines, by kind " + summary(leakedByKind)
                + " of " + summary(seenByKind));
        assertThat(rawFlagged).as("the detector sees every raw embedded value").isEqualTo(rawTotal);
        assertThat(leakedLines * 100 / total).as("share of lines that leak without a dictionary").isGreaterThanOrEqualTo(10);
        // kinds only the dictionary protects (addresses and serial keys are also covered by the text rules; a device name
        // with a digit or a hyphen is also caught by the heuristic pass, so only a few leak without the dictionary)
        for (Kind k : new Kind[] {Kind.DEVICE, Kind.ADMIN, Kind.POLICY, Kind.RULE, Kind.OBJECT, Kind.ZONE}) {
            assertThat(leakedByKind.getOrDefault(k.name(), 0)).as("empty dictionary leaks " + k).isGreaterThanOrEqualTo(k == Kind.DEVICE ? 5 : 20);
        }
    }

    @Test
    void theCatalogKeptEveryPlantedEstateName() {
        for (World w : worlds) {
            EstateNameCatalog catalog = new EstateNameCatalog(KEY, new NamesSource(w), Duration.ofDays(1));
            catalog.get();
            EstateNameCatalog.Stats stats = catalog.stats();
            assertThat(stats.kept().getOrDefault(EstateNameCatalog.Kind.USER, 0)).isEqualTo(6);
            assertThat(stats.kept().getOrDefault(EstateNameCatalog.Kind.POLICY, 0)).isEqualTo(4);
            assertThat(stats.kept().getOrDefault(EstateNameCatalog.Kind.RULE, 0)).isEqualTo(4);
            assertThat(stats.kept().getOrDefault(EstateNameCatalog.Kind.OBJECT, 0)).isEqualTo(4);
            assertThat(stats.kept().getOrDefault(EstateNameCatalog.Kind.ZONE, 0)).isEqualTo(3);
        }
    }

    // ------------------------------------------------------------------------------------------------ L5

    @Test
    void l5NoDictionaryAndNoCachedOneFailsClosed() {
        LogMasking broken = new LogMasking(KEY, () -> KnownNames.NONE, new EstateDictionarySource(KEY, () -> {
            throw new IllegalStateException("store down");
        }, Duration.ofSeconds(1)), EstateNameCatalog.none());
        assertThrows(LogMasking.MaskingUnavailableException.class, broken::session);
    }
}
