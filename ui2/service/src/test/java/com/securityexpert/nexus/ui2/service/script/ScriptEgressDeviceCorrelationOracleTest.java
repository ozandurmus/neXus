package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDraft;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.CreateScriptCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.Outcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.RunOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.UpdateSettingsCommand;

/**
 * Seeded oracle for the script egress list: the {@code host:port} grammar and the enrolled-device correlation
 * ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.1 and Amendment 2026-11-18 item 2; PO decision 2026-11-18: a device
 * address in the egress list is a warning, never a refusal; a malformed entry is a syntax refusal
 * {@code INVALID_EGRESS}). Everything goes through the public service API ({@code create}, {@code updateSettings},
 * {@code runNow}); the expected answers come from the references below, written from the contract text, not from the
 * service code.
 *
 * <p>Part 1 (grammar): {@link #refAccepts} is a regex acceptor of its own: a bare host is dot-separated labels of
 * ASCII letters, digits and hyphen plus exactly one colon; a bracketed host is hex digits and colons; the port is ASCII
 * decimal digits with a value of 1..65535; no whitespace inside, no slash; surrounding whitespace is trimmed. Several
 * thousand entries per seed are produced by mutating valid ones. The service must accept exactly what the reference
 * accepts, refuse a list with any bad entry as {@code 400 INVALID_EGRESS} and store nothing, store the lower-case
 * canonical form, accept that form again unchanged (idempotent), and fold entries that differ only by case (or by a
 * leading zero in the port) to one, first seen first.</p>
 *
 * <p>Part 2 (correlation): devices with an address in many spellings (the stored side) are paired with declared hosts
 * in many spellings. {@link #refAddr} turns an address into a 128-bit number on its own (an IPv4 address equals its
 * IPv4-mapped IPv6 form); a device is an egress target exactly when it is not DRAFT and its address denotes the same
 * number as the declared host, or, for a name, when both names are equal ignoring case. No name is resolved: the test
 * JVM carries a recording delegate resolver ({@link RecordingInetAddressResolverProvider}) and the oracle asserts that
 * the service asked it nothing. The stand-in repositories keep the production data-access semantics: the endpoint
 * lookup knows no enrollment state and the stored-host query compares text.</p>
 *
 * <p>The {@code OBSERVED_} tests pin how the service reads the old C resolver spellings (integer, octal and hex octets).
 * They record a fact for the Product Owner; they are not a verdict.</p>
 *
 * <p>Nothing here is real-environment validation.</p>
 */
class ScriptEgressDeviceCorrelationOracleTest {

    private static final long[] SEEDS = {20261129L, 7340211L, 91827364L};
    private static final Instant FIXED_NOW = Instant.parse("2026-11-29T10:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
    private static final String ACTOR = "secadmin";

    @TempDir
    Path tempDir;

    // ------------------------------------------------------------------ Part 1: grammar reference

    private static final Pattern REF_BRACKET = Pattern.compile("\\[([0-9A-Fa-f:]+)\\]:([0-9]+)");
    private static final Pattern REF_NAME = Pattern.compile("([A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*):([0-9]+)");

    /** The canonical stored form of an entry the reference accepts, empty when the reference refuses it. */
    private static Optional<String> refCanonical(String entry) {
        if (entry == null) {
            return Optional.empty();
        }
        String e = entry.strip();
        java.util.regex.Matcher bracket = REF_BRACKET.matcher(e);
        java.util.regex.Matcher name = REF_NAME.matcher(e);
        String host;
        String port;
        boolean bracketed;
        if (bracket.matches()) {
            host = bracket.group(1);
            port = bracket.group(2);
            bracketed = true;
        } else if (name.matches()) {
            host = name.group(1);
            port = name.group(2);
            bracketed = false;
        } else {
            return Optional.empty();
        }
        BigInteger value = new BigInteger(port);
        if (value.signum() < 1 || value.compareTo(BigInteger.valueOf(65535)) > 0) {
            return Optional.empty();
        }
        String lower = host.toLowerCase(Locale.ROOT);
        return Optional.of((bracketed ? "[" + lower + "]" : lower) + ":" + value);
    }

    private static boolean refAccepts(String entry) {
        return refCanonical(entry).isPresent();
    }

    // ------------------------------------------------------------------ Part 1: entry generator

    private static final String LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-";

    private static String label(Random r) {
        int n = 1 + r.nextInt(8);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            sb.append(LABEL_CHARS.charAt(r.nextInt(LABEL_CHARS.length())));
        }
        return sb.toString();
    }

    private static String hex4(Random r) {
        return Integer.toHexString(r.nextInt(0x10000));
    }

    private static int portOf(Random r) {
        return switch (r.nextInt(5)) {
            case 0 -> 1;
            case 1 -> 65535;
            case 2 -> 22;
            case 3 -> 443;
            default -> 1 + r.nextInt(65535);
        };
    }

    /** One valid entry of a random shape (host, IPv4, bracketed IPv6, mixed-case host). */
    private static String validEntry(Random r) {
        int port = portOf(r);
        return switch (r.nextInt(5)) {
            case 0 -> label(r) + ":" + port;
            case 1 -> label(r) + "." + label(r) + "." + label(r) + ":" + port;
            case 2 -> (r.nextBoolean() ? "192.0.2." : "198.51.100.") + r.nextInt(256) + ":" + port;
            case 3 -> {
                String h = r.nextBoolean()
                        ? "2001:db8::" + hex4(r)
                        : "2001:db8:" + hex4(r) + ":" + hex4(r) + ":" + hex4(r) + ":" + hex4(r) + ":" + hex4(r) + ":"
                                + hex4(r);
                yield "[" + (r.nextBoolean() ? h : h.toUpperCase(Locale.ROOT)) + "]:" + port;
            }
            default -> {
                String h = label(r) + "." + label(r);
                yield mixCase(r, h) + ":" + port;
            }
        };
    }

    private static String mixCase(Random r, String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            sb.append(r.nextBoolean() ? Character.toUpperCase(c) : c);
        }
        return sb.toString();
    }

    private static final int MUTATION_KINDS = 33;

    /** Applies mutation {@code kind} (0..32) to a valid entry; the result may still be valid. */
    private static String mutate(Random r, String e, int kind) {
        int colon = e.lastIndexOf(':');
        String host = e.substring(0, colon);
        String port = e.substring(colon + 1);
        String bareHost = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
        return switch (kind) {
            case 0 -> e.toUpperCase(Locale.ROOT);
            case 1 -> host + port;
            case 2 -> e + ":";
            case 3 -> host + "::" + port;
            case 4 -> host.startsWith("[") ? bareHost + ":" + port : "[" + host + "]:" + port;
            case 5 -> host + ":0";
            case 6 -> host + ":65536";
            case 7 -> host + ":65535";
            case 8 -> host + ":+" + port;
            case 9 -> host + ":0" + port;
            case 10 -> host + ":" + arabicIndic(port);
            case 11 -> host + ".:" + port;
            case 12 -> "." + e;
            case 13 -> host.startsWith("[") || bareHost.length() < 2
                    ? e
                    : bareHost.charAt(0) + ".." + bareHost.substring(1) + ":" + port;
            case 14 -> e.charAt(0) + " " + e.substring(1);
            case 15 -> e.charAt(0) + "\t" + e.substring(1);
            case 16 -> "  " + e + "  ";
            case 17 -> "\t" + e + "\n";
            case 18 -> host + "/24:" + port;
            case 19 -> "";
            case 20 -> "   ";
            case 21 -> host + ":-1";
            case 22 -> host + ":" + port + "a";
            case 23 -> host + ":99999999999999999999";
            case 24 -> e + ":" + port;
            case 25 -> "http://" + e;
            case 26 -> "user@" + e;
            case 27 -> host.startsWith("[") ? "[" + bareHost + "_]:" + port : bareHost + "_x:" + port;
            case 28 -> "hést:" + port;
            case 29 -> host + ":";
            case 30 -> " " + e;
            case 31 -> host.startsWith("[") ? host.substring(0, host.length() - 1) + ":" + port : "[" + e;
            default -> e + "/24";
        };
    }

    private static String arabicIndic(String digits) {
        StringBuilder sb = new StringBuilder();
        for (char c : digits.toCharArray()) {
            sb.append((char) ('٠' + (c - '0')));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ Part 2: address reference

    private static final BigInteger MAPPED_PREFIX = BigInteger.valueOf(0xffffL).shiftLeft(32);

    /** The 128-bit number of a numeric address (IPv4 as its IPv4-mapped IPv6 value), empty for a name. */
    private static Optional<BigInteger> refAddr(String text) {
        String t = text.strip();
        if (t.indexOf(':') < 0) {
            return refV4(t).map(MAPPED_PREFIX::or);
        }
        return refV6(t);
    }

    private static Optional<BigInteger> refV4(String t) {
        String[] octets = t.split("\\.", -1);
        if (octets.length != 4) {
            return Optional.empty();
        }
        BigInteger v = BigInteger.ZERO;
        for (String o : octets) {
            if (!o.matches("[0-9]{1,3}") || Integer.parseInt(o) > 255) {
                return Optional.empty();
            }
            v = v.shiftLeft(8).add(BigInteger.valueOf(Integer.parseInt(o)));
        }
        return Optional.of(v);
    }

    private static Optional<BigInteger> refV6(String t) {
        int dc = t.indexOf("::");
        if (dc != t.lastIndexOf("::")) {
            return Optional.empty();
        }
        List<Integer> left = groups(dc < 0 ? t : t.substring(0, dc), dc < 0);
        List<Integer> right = dc < 0 ? List.of() : groups(t.substring(dc + 2), true);
        if (left == null || right == null) {
            return Optional.empty();
        }
        List<Integer> all = new ArrayList<>(left);
        if (dc < 0) {
            if (left.size() != 8) {
                return Optional.empty();
            }
        } else {
            if (left.size() + right.size() > 7) {
                return Optional.empty();
            }
            while (all.size() + right.size() < 8) {
                all.add(0);
            }
            all.addAll(right);
        }
        BigInteger v = BigInteger.ZERO;
        for (int g : all) {
            v = v.shiftLeft(16).add(BigInteger.valueOf(g));
        }
        return Optional.of(v);
    }

    private static List<Integer> groups(String s, boolean allowV4Tail) {
        List<Integer> out = new ArrayList<>();
        if (s.isEmpty()) {
            return out;
        }
        String[] parts = s.split(":", -1);
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (allowV4Tail && i == parts.length - 1 && p.contains(".")) {
                Optional<BigInteger> v4 = refV4(p);
                if (v4.isEmpty()) {
                    return null;
                }
                out.add(v4.get().shiftRight(16).intValue());
                out.add(v4.get().intValue() & 0xffff);
            } else if (p.matches("[0-9a-fA-F]{1,4}")) {
                out.add(Integer.parseInt(p, 16));
            } else {
                return null;
            }
        }
        return out;
    }

    /** The host part of a stored or declared address text: inside the brackets, before a single colon, or all of it. */
    private static String refHostOf(String text) {
        String t = text.strip();
        if (t.startsWith("[")) {
            return t.substring(1, t.indexOf(']'));
        }
        int first = t.indexOf(':');
        if (first >= 0 && first == t.lastIndexOf(':')) {
            return t.substring(0, first);
        }
        return t;
    }

    /** The identity two address texts are compared by: the number for an address, the lower-case text for a name. */
    private static String refKey(String addressText) {
        String host = refHostOf(addressText);
        return refAddr(host).map(v -> "ip:" + v.toString(16)).orElse("name:" + host.toLowerCase(Locale.ROOT));
    }

    // ------------------------------------------------------------------ fixtures

    private enum Mode { BOTH, SUMMARY_ONLY, ENDPOINT_ONLY }

    private record Dev(String id, DeviceEnrollmentState state, Optional<String> summaryAddr,
            Optional<String> endpointAddr, String storedText) {
    }

    /** DeviceRepository stand-in with the production read semantics of listAll, endpoint and endpoint-address lookups. */
    private static final class FakeDevices implements DeviceRepository {
        final List<Dev> devs = new ArrayList<>();

        @Override
        public List<DeviceSummaryRecord> listAll() {
            List<DeviceSummaryRecord> out = new ArrayList<>();
            for (Dev d : devs) {
                out.add(new DeviceSummaryRecord(d.id(), "gateway", "check_point", d.state(),
                        Optional.of("FW-TANGO-04"), Optional.empty(), Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        d.summaryAddr(), Optional.empty(), false, false));
            }
            return out;
        }

        /** As JooqDeviceRepository: lower(trim(address_ref)) = lower(address), whatever the enrollment state. */
        @Override
        public Optional<String> findDeviceIdByEndpointAddress(String addressRef) {
            if (addressRef == null || addressRef.isBlank()) {
                return Optional.empty();
            }
            return devs.stream()
                    .filter(d -> d.endpointAddr().isPresent()
                            && d.endpointAddr().get().strip().toLowerCase(Locale.ROOT)
                                    .equals(addressRef.strip().toLowerCase(Locale.ROOT)))
                    .map(Dev::id).findFirst();
        }

        @Override
        public Optional<EndpointRecord> findEndpointByDeviceId(String id) {
            return devs.stream().filter(d -> d.id().equals(id)).findFirst()
                    .flatMap(d -> d.endpointAddr().map(a -> new EndpointRecord("EP-" + id, id, "ssh", a, FIXED_NOW)));
        }

        @Override public Optional<DeviceRecord> find(String id) { return Optional.empty(); }
        @Override public Optional<EndpointRecord> findEndpoint(String id) { return Optional.empty(); }
        @Override public String registerDraft(DeviceDraft d, String a, String act) { throw new UnsupportedOperationException(); }
        @Override public boolean transitionEnrollmentState(String d, DeviceEnrollmentState f, DeviceEnrollmentState t, String a, String act) { throw new UnsupportedOperationException(); }
        @Override public boolean withdrawDraft(String d, String a, String act) { throw new UnsupportedOperationException(); }
        @Override public boolean setDisabled(String d, boolean dis, String a, String act) { throw new UnsupportedOperationException(); }
        @Override public boolean recordConfirmSuccess(String d, DeviceConfirmFacts f, String a, String act) { throw new UnsupportedOperationException(); }
        @Override public Optional<DeviceConfirmFacts> findConfirmFacts(String d) { return Optional.empty(); }
    }

    /** ScriptRepository stand-in; the stored-host query compares text like the SQL of JooqScriptRepository. */
    private static final class Repo implements ScriptRepository {
        final FakeDevices devices;
        final Map<String, ScriptRecord> scripts = new LinkedHashMap<>();
        final Map<String, List<ScriptVersionRecord>> versions = new LinkedHashMap<>();

        Repo(FakeDevices devices) {
            this.devices = devices;
        }

        @Override
        public List<String> findEnrolledDeviceIdsByEndpointHosts(List<String> hosts) {
            Set<String> matched = new LinkedHashSet<>();
            for (String host : hosts) {
                String h = host.strip().toLowerCase(Locale.ROOT);
                for (Dev d : devices.devs) {
                    if (d.state() == DeviceEnrollmentState.DRAFT || d.endpointAddr().isEmpty()) {
                        continue;
                    }
                    String ref = d.endpointAddr().get().strip().toLowerCase(Locale.ROOT);
                    int colon = ref.indexOf(':');
                    String first = (colon < 0 ? ref : ref.substring(0, colon)).strip();
                    if (ref.equals(h) || first.equals(h)) {
                        matched.add(d.id());
                    }
                }
            }
            return List.copyOf(matched);
        }

        @Override public List<ScriptRecord> findAll() { return List.copyOf(scripts.values()); }
        @Override public Optional<ScriptRecord> findById(String id) { return Optional.ofNullable(scripts.get(id)); }
        @Override public Optional<ScriptRecord> findByName(String name) {
            return scripts.values().stream().filter(s -> s.name().equals(name)).findFirst();
        }
        @Override public List<ScriptVersionRecord> findVersions(String id) {
            return List.copyOf(versions.getOrDefault(id, List.of()));
        }
        @Override public Optional<ScriptVersionRecord> findVersion(String id, int v) {
            return versions.getOrDefault(id, List.of()).stream().filter(x -> x.version() == v).findFirst();
        }
        @Override public ScriptRecord create(ScriptRecord s, ScriptVersionRecord v, String actor, String action) {
            scripts.put(s.scriptId(), s);
            versions.put(s.scriptId(), new ArrayList<>(List.of(v)));
            return s;
        }
        @Override public ScriptRecord appendVersion(String id, ScriptVersionRecord v, String actor, String action) {
            throw new UnsupportedOperationException();
        }
        @Override public Optional<ScriptRecord> updateSettings(String id, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, String runAs, String actor, String action) {
            return updateSettings(id, enabled, schedule, timeoutSeconds, egress, egressDeviceTargets, credentialRefs,
                    notifyMode, false, runAs, actor, action);
        }
        @Override public Optional<ScriptRecord> updateSettings(String id, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, boolean mailOnFailureOnly, String runAs, String actor, String action) {
            ScriptRecord e = scripts.get(id);
            if (e == null) {
                return Optional.empty();
            }
            ScriptRecord u = new ScriptRecord(e.scriptId(), e.name(), e.kind(), e.currentVersion(), enabled, schedule,
                    timeoutSeconds, egress, egressDeviceTargets, credentialRefs, notifyMode, runAs,
                    e.createdByActorFingerprint(), e.createdAt(), FIXED_NOW, false);
            scripts.put(id, u);
            return Optional.of(u);
        }
        @Override public Optional<ScriptRecord> setEnabled(String id, boolean enabled, String actor, String action) {
            throw new UnsupportedOperationException();
        }
        @Override public Optional<ScriptRunRecord> admitRun(String jobId, String scriptId, int version, String triggerKind,
                Optional<Instant> scheduledSlot, String runAs, List<String> egressDeclared,
                List<String> egressDeviceTargets, List<String> credentialRefs, Instant requestedAt,
                String requestedBy, String actionId) {
            return Optional.of(new ScriptRunRecord(
                    jobId, scriptId, version, "REQUESTED", Optional.empty(), triggerKind, scheduledSlot,
                    runAs, requestedBy, requestedAt, Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), 0, 0, false, false, Optional.empty(), Optional.empty(), null,
                    Optional.empty(), Optional.empty(), Optional.empty(), egressDeclared, egressDeviceTargets,
                    credentialRefs, Optional.empty(), Optional.empty()));
        }
    }

    private static final class Fixture {
        final FakeDevices devices = new FakeDevices();
        final Repo repo = new Repo(devices);
        final ScriptExecutionService service;
        int created;

        Fixture(Path root) {
            byte[] key = new byte[32];
            for (int i = 0; i < key.length; i++) {
                key[i] = (byte) (i * 7 + 1);
            }
            FileArtefactStore store = new FileArtefactStore(root,
                    ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
            CredentialReferenceRepository creds = new CredentialReferenceRepository() {
                @Override
                public boolean exists(String id) {
                    return false;
                }

                @Override
                public Optional<CredentialReferenceRecord> find(String id) {
                    return Optional.empty();
                }
            };
            service = new ScriptExecutionService(repo, creds, devices, store, FIXED_CLOCK, 65536);
        }

        Outcome create(String tag, List<String> egress) {
            return service.create(new CreateScriptCommand(
                    "egress-oracle-" + tag + "-" + (created++), "egress.sh", "sh",
                    "echo ok\n".getBytes(StandardCharsets.UTF_8), null, true, 60, egress, List.of(), "none", null),
                    ACTOR);
        }

        String createOk(String tag, List<String> egress) {
            return assertInstanceOf(Outcome.Ok.class, create(tag, egress)).details().script().scriptId();
        }

        Outcome patch(String scriptId, List<String> egress) {
            return service.updateSettings(scriptId, new UpdateSettingsCommand(
                    Optional.empty(), false, Optional.empty(), Optional.empty(), Optional.of(egress),
                    Optional.empty(), Optional.empty(), Optional.empty()), ACTOR);
        }
    }

    // ------------------------------------------------------------------ Part 1: grammar oracle

    @ParameterizedTest
    @ValueSource(longs = {20261129L, 7340211L, 91827364L})
    void grammarOracleMatchesTheReferenceAcceptor(long seed) {
        Random r = new Random(seed);
        Fixture fx = new Fixture(tempDir.resolve("grammar-" + seed));
        String scriptId = fx.createOk("base" + seed, List.of("198.51.100.1:22"));
        List<String> current = List.of("198.51.100.1:22");
        Map<Integer, Integer> mutationReach = new TreeMap<>();
        int cases = 0;
        int accepted = 0;
        int refused = 0;
        int collapsed = 0;
        int viaCreate = 0;
        final int total = 3000;
        for (int i = 0; i < total; i++) {
            List<String> list = new ArrayList<>();
            int size = r.nextInt(8) == 0 ? 2 + r.nextInt(3) : 1;
            StringBuilder tag = new StringBuilder();
            for (int k = 0; k < size; k++) {
                String e = validEntry(r);
                if (r.nextInt(100) < 55) {
                    int kind = r.nextInt(MUTATION_KINDS);
                    mutationReach.merge(kind, 1, Integer::sum);
                    e = mutate(r, e, kind);
                    tag.append('m').append(kind).append(' ');
                }
                list.add(e);
                if (k > 0 && r.nextInt(3) == 0) {
                    // a case twin of an earlier entry: must fold into it
                    list.add(r.nextBoolean() ? list.get(0).toUpperCase(Locale.ROOT) : list.get(0));
                }
            }
            if (r.nextInt(150) == 0) {
                list.add(null);
                tag.append("null ");
            }
            String where = "seed=" + seed + " case=" + i + " " + tag + "list=" + list;
            cases++;

            boolean allOk = list.stream().allMatch(ScriptEgressDeviceCorrelationOracleTest::refAccepts);
            Set<String> expected = new LinkedHashSet<>();
            if (allOk) {
                list.forEach(e -> expected.add(refCanonical(e).orElseThrow()));
            }

            boolean useCreate = i % 12 == 0;
            Outcome outcome;
            if (useCreate) {
                viaCreate++;
                int before = fx.repo.scripts.size();
                outcome = fx.create("g" + seed, list);
                if (!allOk) {
                    assertEquals(before, fx.repo.scripts.size(), "a refused create stores nothing; " + where);
                }
            } else {
                outcome = fx.patch(scriptId, list);
            }
            if (allOk) {
                accepted++;
                if (expected.size() < list.size()) {
                    collapsed++;
                }
                var ok = assertInstanceOf(Outcome.Ok.class, outcome, "reference accepts, service refused; " + where);
                List<String> stored = ok.details().script().egress();
                assertEquals(List.copyOf(expected), stored, "canonical list; " + where);
                for (String s : stored) {
                    assertEquals(s.toLowerCase(Locale.ROOT), s, "stored form is lower-case; " + where);
                }
                if (!useCreate) {
                    assertEquals(stored, fx.repo.scripts.get(scriptId).egress(), "persisted; " + where);
                    current = stored;
                }
                // idempotent: the canonical form submitted again is accepted and unchanged
                var again = assertInstanceOf(Outcome.Ok.class, fx.patch(scriptId, stored), "re-submit; " + where);
                assertEquals(stored, again.details().script().egress(), "idempotent; " + where);
                current = stored;
            } else {
                refused++;
                var refusal = assertInstanceOf(Outcome.Refused.class, outcome, "reference refuses, service accepted; " + where);
                assertEquals(400, refusal.status(), where);
                assertEquals("INVALID_EGRESS", refusal.code(), where);
                if (!useCreate) {
                    assertEquals(current, fx.repo.scripts.get(scriptId).egress(), "a refused list stores nothing; " + where);
                }
            }
        }
        assertTrue(cases >= 2000, "cases " + cases);
        assertTrue(accepted >= 300, "accepted " + accepted);
        assertTrue(refused >= 300, "refused " + refused);
        assertTrue(collapsed >= 20, "case/leading-zero collapses reached " + collapsed);
        assertTrue(viaCreate >= 200, "cases through create " + viaCreate);
        assertEquals(MUTATION_KINDS, mutationReach.size(), "every mutation kind reached: " + mutationReach);
        mutationReach.forEach((k, n) -> assertTrue(n >= 20, "mutation " + k + " reached " + n));
    }

    @Test
    void emptyAndAbsentEgressListsAreAcceptedAndStoreNothing() {
        Fixture fx = new Fixture(tempDir.resolve("empty"));
        String id = fx.createOk("empty", List.of("192.0.2.5:22"));
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of()));
        assertEquals(List.of(), ok.details().script().egress());
        assertEquals(List.of(), ok.details().script().egressDeviceTargets());
        assertInstanceOf(Outcome.Ok.class, fx.create("null-list", null));
        assertEquals(List.of(), fx.repo.findByName("egress-oracle-null-list-" + (fx.created - 1)).orElseThrow().egress());
    }

    @Test
    void regressionPortWithPlusSignOrNonAsciiDigitsIsASyntaxRefusal() {
        Fixture fx = new Fixture(tempDir.resolve("port-syntax"));
        String id = fx.createOk("port", List.of("192.0.2.5:22"));
        for (String bad : List.of("host:+22", "192.0.2.5:٢٢", "[2001:db8::1]:+22", "host:２２")) {
            var refusal = assertInstanceOf(Outcome.Refused.class, fx.patch(id, List.of(bad)), bad);
            assertEquals("INVALID_EGRESS", refusal.code(), bad);
            assertEquals(List.of("192.0.2.5:22"), fx.repo.scripts.get(id).egress(), bad);
        }
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("Host.Example:0022", "host.example:22")));
        assertEquals(List.of("host.example:22"), ok.details().script().egress());
    }

    // ------------------------------------------------------------------ Part 2: correlation oracle

    /** Stored spellings of enrolled-device addresses: one device per spelling and per data source. */
    private static final List<String> STORED_ENROLLED = List.of(
            "192.0.2.10",
            "192.0.2.10:443",
            "[2001:db8::1]:443",
            "2001:db8::1",
            "2001:DB8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0:0:0:0:1",
            "[2001:DB8:0:0:0:0:0:1]:8443",
            "::ffff:192.0.2.10",
            "::ffff:c000:20a",
            "[::ffff:c000:020a]:22",
            "0:0:0:0:0:ffff:c000:20a",
            "198.51.100.25",
            "198.51.100.25:22",
            "2001:db8::2",
            "[2001:db8::2]:443",
            "192.0.2.11",
            "FW-TANGO-04.example.net",
            "fw-juliet-06.example.net:443");

    private static final List<String> STORED_DRAFT = List.of(
            "192.0.2.99", "[2001:db8::99]:443", "fw-draft-02.example.net", "192.0.2.77:443");

    /** Declared hosts in many spellings; every one is a grammatical entry. */
    private static final List<String> DECLARED = List.of(
            "192.0.2.10:22",
            "[::ffff:c000:020a]:22",
            "[::FFFF:C000:20A]:22",
            "[0:0:0:0:0:ffff:c000:20a]:22",
            "[2001:db8::1]:22",
            "[2001:DB8::1]:22",
            "[2001:0db8:0:0:0:0:0:1]:22",
            "[2001:db8:0:0:0:0:0:1]:22",
            "[2001:0db8:0000:0000:0000:0000:0000:0001]:22",
            "198.51.100.25:22",
            "[2001:db8::2]:22",
            "[2001:db8:0:0:0:0:0:2]:22",
            "192.0.2.11:22",
            "192.0.2.12:22",
            "[2001:db8::3]:22",
            "FW-TANGO-04.EXAMPLE.NET:22",
            "fw-tango-04.example.net:22",
            "fw-tango-04:22",
            "fw-juliet-06.example.net:22",
            "192.0.2.99:22",
            "[2001:db8::99]:22",
            "fw-draft-02.example.net:22",
            "192.0.2.77:22",
            "1.2.3.4.5:22",
            "999.1.1.1:22",
            "[::1]:22");

    private static void populate(FakeDevices devices, boolean withDraft) {
        int n = 0;
        for (String text : STORED_ENROLLED) {
            for (Mode m : Mode.values()) {
                devices.devs.add(device("DEV-E" + (n++), DeviceEnrollmentState.ENROLLED, m, text));
            }
        }
        if (withDraft) {
            for (String text : STORED_DRAFT) {
                for (Mode m : Mode.values()) {
                    devices.devs.add(device("DEV-D" + (n++), DeviceEnrollmentState.DRAFT, m, text));
                }
            }
        }
        devices.devs.add(new Dev("DEV-NOADDR", DeviceEnrollmentState.ENROLLED, Optional.empty(), Optional.empty(), ""));
    }

    private static Dev device(String id, DeviceEnrollmentState state, Mode mode, String text) {
        return new Dev(id, state,
                mode == Mode.ENDPOINT_ONLY ? Optional.empty() : Optional.of(text),
                mode == Mode.SUMMARY_ONLY ? Optional.empty() : Optional.of(text), text);
    }

    private static boolean expectedTarget(Dev d, List<String> declaredEntries) {
        if (d.state() == DeviceEnrollmentState.DRAFT || d.storedText().isEmpty()) {
            return false;
        }
        String storedKey = refKey(d.storedText());
        return declaredEntries.stream().anyMatch(g -> refKey(g).equals(storedKey));
    }

    @Test
    void everyStoredSpellingPairedWithEveryDeclaredSpellingCorrelatesBySameAddress() {
        Fixture fx = new Fixture(tempDir.resolve("matrix"));
        populate(fx.devices, true);
        String id = fx.createOk("matrix", List.of());
        RecordingInetAddressResolverProvider.clear();
        Set<String> pairs = new LinkedHashSet<>();
        int positive = 0;
        int negative = 0;
        for (String declared : DECLARED) {
            assertTrue(refAccepts(declared), "declared spelling is grammatical: " + declared);
            var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of(declared)),
                    "a device address is a warning, never a refusal: " + declared);
            List<String> targets = ok.details().script().egressDeviceTargets();
            assertEquals(new LinkedHashSet<>(targets).size(), targets.size(), "no duplicate targets; " + declared);
            for (Dev d : fx.devices.devs) {
                boolean expected = expectedTarget(d, List.of(declared));
                String where = "stored=" + d.storedText() + " state=" + d.state() + " id=" + d.id()
                        + " (summary=" + d.summaryAddr().isPresent() + ", endpoint=" + d.endpointAddr().isPresent()
                        + ") x declared=" + declared;
                assertEquals(expected, targets.contains(d.id()), where);
                pairs.add(d.storedText() + "|" + d.state() + "|" + declared);
                if (expected) {
                    positive++;
                } else {
                    negative++;
                }
            }
            boolean warned = ok.details().warnings().stream().anyMatch(w -> w.contains("direct path outside"));
            assertEquals(!targets.isEmpty(), warned, "the warning appears exactly when targets exist; " + declared);
            for (String t : targets) {
                assertTrue(ok.details().warnings().stream().anyMatch(w -> w.contains(t)),
                        "the warning names " + t + "; " + declared);
            }
            // stable: asking again gives the same ordered list
            var again = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of(declared)));
            assertEquals(targets, again.details().script().egressDeviceTargets(), "stable order; " + declared);
        }
        assertEquals(List.of(), RecordingInetAddressResolverProvider.lookups(),
                "correlation reads stored data only: no name was looked up");
        int storedKinds = STORED_ENROLLED.size() + STORED_DRAFT.size() + 1; // + the device without an address
        assertEquals((long) storedKinds * DECLARED.size(), pairs.size(), "every stored spelling x declared spelling");
        assertTrue(positive >= 150, "pairs that must correlate: " + positive);
        assertTrue(negative >= 1000, "pairs that must not correlate: " + negative);
    }

    @ParameterizedTest
    @ValueSource(longs = {20261129L, 7340211L, 91827364L})
    void randomDeclaredListsCorrelateAsTheUnionOfTheirHostsAndAreRecordedOnRuns(long seed) {
        Random r = new Random(seed);
        Fixture fx = new Fixture(tempDir.resolve("random-" + seed));
        populate(fx.devices, true);
        String id = fx.createOk("rand" + seed, List.of());
        RecordingInetAddressResolverProvider.clear();
        int nonEmpty = 0;
        int empty = 0;
        int runs = 0;
        for (int i = 0; i < 300; i++) {
            List<String> list = new ArrayList<>();
            int size = 1 + r.nextInt(4);
            for (int k = 0; k < size; k++) {
                String g = DECLARED.get(r.nextInt(DECLARED.size()));
                list.add(r.nextInt(4) == 0 ? g.toLowerCase(Locale.ROOT) : g);
            }
            String where = "seed=" + seed + " case=" + i + " list=" + list;
            Outcome out = (i % 5 == 0) ? fx.create("rand" + seed, list) : fx.patch(id, list);
            var ok = assertInstanceOf(Outcome.Ok.class, out, where);
            List<String> targets = ok.details().script().egressDeviceTargets();
            Set<String> expected = new LinkedHashSet<>();
            for (Dev d : fx.devices.devs) {
                if (expectedTarget(d, list)) {
                    expected.add(d.id());
                }
            }
            assertEquals(expected, new LinkedHashSet<>(targets), where);
            assertEquals(targets.size(), new LinkedHashSet<>(targets).size(), "no duplicates; " + where);
            boolean warned = ok.details().warnings().stream().anyMatch(w -> w.contains("direct path outside"));
            assertEquals(!targets.isEmpty(), warned, where);
            if (targets.isEmpty()) {
                empty++;
            } else {
                nonEmpty++;
            }
            List<String> shuffled = new ArrayList<>(list);
            Collections.shuffle(shuffled, r);
            if (i % 5 != 0) {
                var shuffledOk = assertInstanceOf(Outcome.Ok.class, fx.patch(id, shuffled), where);
                assertEquals(expected, new LinkedHashSet<>(shuffledOk.details().script().egressDeviceTargets()),
                        "the order of the declared list does not change the targets; " + where);
                var repeat = assertInstanceOf(Outcome.Ok.class, fx.patch(id, list), where);
                assertEquals(repeat.details().script().egressDeviceTargets(),
                        assertInstanceOf(Outcome.Ok.class, fx.patch(id, list)).details().script().egressDeviceTargets(),
                        "stable order; " + where);
                if (i % 10 == 1) {
                    var run = assertInstanceOf(RunOutcome.RunSubmitted.class, fx.service.runNow(id, "operator-1"), where);
                    assertEquals(repeat.details().script().egressDeviceTargets(), run.run().egressDeviceTargets(),
                            "a run records the script's targets; " + where);
                    runs++;
                }
            }
        }
        assertEquals(List.of(), RecordingInetAddressResolverProvider.lookups(), "no name was looked up");
        assertTrue(nonEmpty >= 100, "lists with targets " + nonEmpty);
        assertTrue(empty >= 20, "lists without targets " + empty);
        assertTrue(runs >= 20, "runs checked " + runs);
    }

    @Test
    void updateSettingsReCorrelatesAgainstTheDevicesStoredNowAndRunNowCopiesTheTargets() {
        Fixture fx = new Fixture(tempDir.resolve("recorrelate"));
        String id = fx.createOk("recorr", List.of("[2001:db8::7]:22"));
        assertEquals(List.of(), fx.repo.scripts.get(id).egressDeviceTargets());
        fx.devices.devs.add(device("DEV-LATE", DeviceEnrollmentState.ENROLLED, Mode.BOTH, "2001:db8:0:0:0:0:0:7"));
        fx.devices.devs.add(device("DEV-DRAFT-LATE", DeviceEnrollmentState.DRAFT, Mode.BOTH, "2001:db8::7"));
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("[2001:db8::7]:22")));
        assertEquals(List.of("DEV-LATE"), ok.details().script().egressDeviceTargets());
        assertTrue(ok.details().warnings().stream().anyMatch(w -> w.contains("DEV-LATE")));
        var run = assertInstanceOf(RunOutcome.RunSubmitted.class, fx.service.runNow(id, "operator-1"));
        assertEquals(List.of("DEV-LATE"), run.run().egressDeviceTargets());
        assertEquals(List.of("[2001:db8::7]:22"), run.run().egressDeclared());
    }

    // ------------------------------------------------------------------ regressions the oracle proved

    @Test
    void regressionStoredCompressedAndDeclaredExpandedSpellingsOfOneAddressMeetBothWays() {
        Fixture fx = new Fixture(tempDir.resolve("spelling"));
        fx.devices.devs.add(device("DEV-COMPRESSED", DeviceEnrollmentState.ENROLLED, Mode.SUMMARY_ONLY, "2001:db8::1"));
        fx.devices.devs.add(device("DEV-EXPANDED", DeviceEnrollmentState.ENROLLED, Mode.SUMMARY_ONLY,
                "2001:0db8:0000:0000:0000:0000:0000:0001"));
        fx.devices.devs.add(device("DEV-MAPPED", DeviceEnrollmentState.ENROLLED, Mode.SUMMARY_ONLY, "::ffff:c000:20a"));
        String id = fx.createOk("spell", List.of());
        for (String declared : List.of("[2001:0db8:0:0:0:0:0:1]:22", "[2001:db8::1]:22")) {
            var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of(declared)));
            assertEquals(Set.of("DEV-COMPRESSED", "DEV-EXPANDED"), new LinkedHashSet<>(ok.details().script().egressDeviceTargets()),
                    declared);
        }
        var v4 = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("192.0.2.10:22")));
        assertEquals(List.of("DEV-MAPPED"), v4.details().script().egressDeviceTargets());
    }

    @Test
    void regressionDraftDeviceFoundByTheEndpointAddressLookupIsNeverATarget() {
        Fixture fx = new Fixture(tempDir.resolve("draft"));
        // the endpoint lookup answers for any enrollment state, the summary list shows the state
        fx.devices.devs.add(device("DEV-DRAFT", DeviceEnrollmentState.DRAFT, Mode.BOTH, "192.0.2.99"));
        String id = fx.createOk("draft", List.of());
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("192.0.2.99:22")));
        assertEquals(List.of(), ok.details().script().egressDeviceTargets());
        assertFalse(ok.details().warnings().stream().anyMatch(w -> w.contains("direct path outside")));
    }

    @Test
    void regressionNumericLookingHostThatIsNoAddressIsNeverHandedToTheResolver() {
        Fixture fx = new Fixture(tempDir.resolve("dns"));
        populate(fx.devices, false);
        String id = fx.createOk("dns", List.of());
        RecordingInetAddressResolverProvider.clear();
        for (String declared : List.of("1.2.3.4.5:22", "999.1.1.1:22", "256.256.256.256:80", "0.0.0.0.0:1",
                "[1:2:3:4:5:6:7:8:9]:22", "[:::]:22", "[1::2::3]:22", "[abcde::1]:22", "[1]:22", "4294967296:22",
                "00000000000000000000ffffc000020a:22")) {
            assertTrue(refAccepts(declared), declared);
            assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of(declared)), declared);
        }
        assertEquals(List.of(), RecordingInetAddressResolverProvider.lookups(),
                "the egress list is never resolved while it is saved");
    }

    // ------------------------------------------------------------------ OBSERVED_: spellings a C resolver reads differently

    private List<String> targetsOfDeclared(String declared) {
        Fixture fx = new Fixture(tempDir.resolve("obs-" + Math.abs(declared.hashCode())));
        fx.devices.devs.add(device("DEV-OBS", DeviceEnrollmentState.ENROLLED, Mode.BOTH, "192.0.2.10"));
        String id = fx.createOk("obs", List.of());
        RecordingInetAddressResolverProvider.clear();
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of(declared)));
        assertEquals(List.of(), RecordingInetAddressResolverProvider.lookups(), declared);
        return ok.details().script().egressDeviceTargets();
    }

    // PO: an integer or a three-part IPv4 spelling means the same address to Java and to a C resolver; the broker resolves with Java, so it can be dialled and is warned.
    @Test
    void OBSERVED_integerAndShortIpv4SpellingsAreReadAsTheAddressTheyDenote() {
        assertEquals(List.of("DEV-OBS"), targetsOfDeclared("3221225994:22"));
        assertEquals(List.of("DEV-OBS"), targetsOfDeclared("192.0.522:22"));
        assertEquals(List.of("DEV-OBS"), targetsOfDeclared("192.522:22"));
    }

    // PO: a zero-padded octet is read as decimal here and by the broker's Java resolver, as octal by a C resolver (192.0.2.010 is .10 here, .8 there); the pod's policy lists the Java reading, so the C reading is not allowed through.
    @Test
    void OBSERVED_zeroPaddedOctetIsReadAsDecimalNotOctal() {
        assertEquals(List.of("DEV-OBS"), targetsOfDeclared("192.0.2.010:22"));
        assertEquals(List.of(), targetsOfDeclared("192.0.2.08:22"));
    }

    // PO: hex and octal octets are no address here; the broker's Java resolver then treats them as a name (a lookup that finds nothing allows no address), so a C resolver's reading (0xC0.0.2.10 is 192.0.2.10) cannot be dialled from a run pod.
    @Test
    void OBSERVED_hexAndOctalPrefixedOctetsAreNotLiteralsAndNeverCorrelate() {
        assertEquals(List.of(), targetsOfDeclared("0xC0.0.2.10:22"));
        assertEquals(List.of(), targetsOfDeclared("0300.0.2.10:22"));
        assertEquals(List.of(), targetsOfDeclared("192.0.2.0x0a:22"));
        assertEquals(List.of(), targetsOfDeclared("0xc000020a:22"));
    }

    // PO: Java reads 4294967296 as 0.0.0.0 (a JDK overflow); this service reads it as no address, so a stored 0.0.0.0 would not be warned for that spelling.
    @Test
    void OBSERVED_integerBeyondTheIpv4RangeIsNoAddress() {
        Fixture fx = new Fixture(tempDir.resolve("obs-zero"));
        fx.devices.devs.add(device("DEV-ZERO", DeviceEnrollmentState.ENROLLED, Mode.BOTH, "0.0.0.0"));
        String id = fx.createOk("zero", List.of());
        var ok = assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("4294967296:22")));
        assertEquals(List.of(), ok.details().script().egressDeviceTargets());
        assertEquals(Arrays.asList("DEV-ZERO"), assertInstanceOf(Outcome.Ok.class, fx.patch(id, List.of("0.0.0.0:22")))
                .details().script().egressDeviceTargets());
    }
}
