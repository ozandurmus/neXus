package com.securityexpert.nexus.ui2.service.privacy;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.sanitizer.core.IdentityTokens;

/**
 * Deterministically pseudonymizes Cluster, Firewall, and Virtual System names
 * while preserving parent-child topology and cross-referencing (PRIVATE_REPLAY_ARCHITECTURE §150).
 */
@Component
public class TopologyNamePseudonymizer {

    private static final List<String> DICTIONARY = List.of(
            "ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT", "GOLF", "HOTEL",
            "INDIA", "JULIET", "KILO", "LIMA", "MIKE", "NOVEMBER", "OSCAR", "PAPA",
            "QUEBEC", "ROMEO", "SIERRA", "TANGO", "UNIFORM", "VICTOR", "WHISKEY", "XRAY",
            "YANKEE", "ZULU", "APOLLO", "BEACON", "CYGNUS", "DARIUS", "HELIOS", "ORION",
            "PHOENIX", "TITAN", "VORTEX"
    );

    private static final Pattern MEMBER_ORDINAL_PATTERN = Pattern.compile("[-_.]?(?:0?([1-9]|10)|m([1-9]|10)|member([1-9]|10)|aa|bb)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}(?:/\\d{1,2})?$");

    /**
     * What a masked projection shows where the source holds no hostname: a missing value, a placeholder, or a
     * management address that a display fallback put in the name column. A fixed word, not a pseudonym, so it can
     * never be mistaken for a healthy device.
     */
    public static final String GAP = "Unknown";

    /** Prefix of {@link #maskUnknownHost}: a keyed, stable token that is plainly a gap and never an {@code FW-} name. */
    public static final String UNKNOWN_HOST_PREFIX = "UNKNOWN-HOST-";
    private static final Pattern UNKNOWN_HOST_TOKEN = Pattern.compile("^UNKNOWN-HOST-[0-9a-f]{6}$");

    /** Placeholder spellings (lower case) that stand for "no hostname"; nothing is normalised beyond this list. */
    private static final java.util.Set<String> PLACEHOLDERS = java.util.Set.of(
            "unknown", "unknown host", "unknown hostname", "unknown-host", "n/a", "none", "null",
            "undefined", "not set", "not available", "-", "--", "?", "(none)", "(null)", "(unknown)");

    private final byte[] secretKey;
    private final IdentityTokens identityTokens;
    private final Map<String, String> clusterCache = new ConcurrentHashMap<>();
    private final Map<String, String> deviceCache = new ConcurrentHashMap<>();
    private final Map<String, String> vsCache = new ConcurrentHashMap<>();

    @org.springframework.beans.factory.annotation.Autowired
    public TopologyNamePseudonymizer(HmacKeyProvider keyProvider) {
        this(keyProvider.getSecretKey());
    }

    public TopologyNamePseudonymizer(byte[] secretKey) {
        this.secretKey = Objects.requireNonNull(secretKey, "secretKey").clone();
        this.identityTokens = new IdentityTokens(this.secretKey);
    }

    /** The one-way {@code SN-} / {@code KIND-} tokens under the same key ({@link #maskSerial}, {@link #maskPayloadToken}). */
    public IdentityTokens identityTokens() {
        return identityTokens;
    }

    /** Uniqueness of cluster and standalone-device pseudonyms (V53); process-local until a database registry is set. */
    private volatile PseudonymRegistry registry = PseudonymRegistry.inMemory();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRegistry(PseudonymRegistry registry) {
        if (registry != null) {
            this.registry = registry;
        }
    }

    /** Word names per prefix: 35 words x digits 1..9 (V53). */
    public static final int WORD_NAME_CAPACITY = 35 * 9;

    /**
     * The computed candidate first, then every other word/digit pair in a fixed walk from it, then one keyed overflow
     * name ({@link #overflowName}). The 315 word names come first, so every name already handed out stays the same; the
     * overflow is only reached when all of them are held by other raw keys (PO decision 2026-12-17,
     * {@code docs/design/PO_DECISION_RECORD_2026_12_17_PSEUDONYM_CAPACITY.md}).
     */
    private List<String> candidates(String prefix, int dictIndex, int suffixNum, String rawKey) {
        List<String> out = new java.util.ArrayList<>(WORD_NAME_CAPACITY + 1);
        for (int i = 0; i < WORD_NAME_CAPACITY; i++) {
            int word = (dictIndex + i / 9) % DICTIONARY.size();
            int digit = ((suffixNum - 1 + i) % 9) + 1;
            out.add(String.format("%s-%s-0%d", prefix, DICTIONARY.get(word), digit));
        }
        out.add(overflowName(prefix, rawKey));
        return out;
    }

    /** Shape of a keyed overflow name: the prefix and 16 lower-case hex, optionally a cluster member suffix. */
    static final Pattern OVERFLOW_NAME = Pattern.compile("^(?:FW|CLS|DOM|MD)-[0-9a-f]{16}(?:-M\\d{1,2})?$");

    /**
     * The keyed overflow name of a raw key ({@code FW-} + 16 hex), built like the keyed fallback of
     * {@link #maskPolicyName}: the first 8 bytes of an HMAC under the pseudonymizer key. Its input is the registry raw
     * key (itself a keyed hash), never the raw value, so the name says nothing of it; the same raw key always gives the
     * same name.
     */
    private String overflowName(String prefix, String rawKey) {
        byte[] hash = hmacSha256("OVERFLOW:" + prefix + ":" + rawKey);
        return prefix + "-" + java.util.HexFormat.of().formatHex(hash, 0, 8);
    }

    private String rawKey(String kind, String raw) {
        byte[] h = hmacSha256("REGISTRY:" + kind + ":" + raw.toUpperCase());
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < 16; i++) {
            hex.append(String.format("%02x", h[i]));
        }
        return hex.toString();
    }

    private final Map<String, String> reverseClusterCache = new ConcurrentHashMap<>();
    private final Map<String, String> rawNameToPseudonym = new ConcurrentHashMap<>();
    private final java.util.Set<String> mintedPseudonyms = ConcurrentHashMap.newKeySet();

    /**
     * Generic operating-system and platform words. A VSYS or device may be named like one (a Palo Alto "root"), but the
     * word also occurs in technical platform text (disk mounts, Semgrep rule IDs such as run-as-non-root-unsafe-value),
     * where substituting it corrupts the finding. These names are masked in their structured name fields, never by
     * free-text substitution (2026-12-03 AIView audit).
     */
    private static final java.util.Set<String> GENERIC_TEXT_WORDS = java.util.Set.of(
            "root", "default", "system", "global", "shared", "common", "local", "localhost", "home", "tmp", "var", "usr",
            "etc", "boot", "data", "logs");

    private void registerTextName(String raw, String masked) {
        if (GENERIC_TEXT_WORDS.contains(raw.toLowerCase(java.util.Locale.ROOT))) {
            return;
        }
        if (raw.length() >= 3 && !raw.matches("\\p{N}+")) {
            // Already registered with this pseudonym: nothing to publish, and no lock (the common case: every row of
            // every response registers its names again). A reader that saw the key here also sees the version bump
            // below, because the bump happens before the put.
            if (!masked.equals(rawNameToPseudonym.get(raw))) {
                synchronized (knownNamesLock) {
                    namesVersion.incrementAndGet();
                    rawNameToPseudonym.put(raw, masked);
                }
            }
            mintedPseudonyms.add(masked);
        }
    }

    public String maskClusterName(String rawClusterName) {
        if (rawClusterName == null || rawClusterName.isBlank()) {
            return rawClusterName;
        }
        String trimmed = rawClusterName.trim();
        if (reverseClusterCache.containsKey(trimmed)) {
            return trimmed;
        }
        String masked = clusterCache.computeIfAbsent(trimmed, this::computeClusterName);
        reverseClusterCache.put(masked, trimmed);
        registerTextName(trimmed, masked);
        return masked;
    }

    public String resolveClusterName(String pseudonym, java.util.function.Supplier<List<String>> candidateSupplier) {
        if (pseudonym == null || pseudonym.isBlank()) {
            return null;
        }
        String resolved = reverseClusterCache.get(pseudonym.trim());
        if (resolved != null) {
            return resolved;
        }
        if (candidateSupplier != null) {
            for (String candidate : candidateSupplier.get()) {
                maskClusterName(candidate);
            }
            return reverseClusterCache.get(pseudonym.trim());
        }
        return null;
    }

    /**
     * True for a value that cannot be a hostname: blank, a placeholder such as "UNKNOWN", an IPv4 literal (with an
     * optional prefix length) or anything with a colon (an IPv6 literal or an address with a port). Only the shape is read; nothing is cast or normalised, and the
     * identity of a real hostname is never touched.
     */
    public static boolean isNotAHostname(String value) {
        if (value == null) {
            return true;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty() || trimmed.contains(":") || IPV4_PATTERN.matcher(trimmed).matches()) {
            return true;
        }
        return PLACEHOLDERS.contains(trimmed.toLowerCase(java.util.Locale.ROOT));
    }

    /** True when {@code masked} is the gap marker, whether the fixed word or a keyed {@link #maskUnknownHost} token. */
    public static boolean isGap(String masked) {
        return masked != null && (GAP.equals(masked) || UNKNOWN_HOST_TOKEN.matcher(masked).matches());
    }

    /**
     * A stable gap token for a device that has no hostname, keyed by an opaque handle (its device ID): the same
     * device always shows the same {@code UNKNOWN-HOST-xxxxxx}, two devices differ, and it can never read as a
     * healthy {@code FW-} name. The key is hashed, never shown.
     */
    public String maskUnknownHost(String opaqueKey) {
        String key = opaqueKey == null ? "" : opaqueKey.trim();
        byte[] hash = hmacSha256("UNKNOWNHOST:" + key);
        return UNKNOWN_HOST_PREFIX + java.util.HexFormat.of().formatHex(hash, 0, 3);
    }

    /**
     * A hostname or FQDN found inside free text (PO decision 2026-12-17, option B). A name this product already holds
     * keeps its pseudonym: a registered device, cluster, virtual system, domain or managed device of this process, or a
     * raw key the registry already holds a name for (read only, so names already handed out stay the same). Any other
     * token gets a keyed {@link #maskUnknownHost} token and never claims a registry name: the {@code FW-}, {@code CLS-},
     * {@code DOM-} and {@code MD-} names stay for real entities. Host names are compared without regard to case, as
     * {@link #maskDeviceName(String, String)} does.
     */
    public String maskFreeTextHost(String token) {
        if (token == null || token.isBlank()) {
            return token;
        }
        String trimmed = token.trim();
        if (UNKNOWN_HOST_TOKEN.matcher(trimmed).matches()) {
            return trimmed;
        }
        if (isNotAHostname(trimmed)) {
            return GAP;
        }
        String known = knownName(trimmed);
        return known != null ? known : maskUnknownHost("free-text:" + trimmed.toUpperCase(java.util.Locale.ROOT));
    }

    private String knownName(String raw) {
        if (deviceDirectory != null) {
            // Registers every device's hostname with its pseudonym (cached for DIRECTORY_TTL).
            disambiguation();
        }
        String direct = rawNameToPseudonym.get(raw);
        if (direct != null) {
            return direct;
        }
        try {
            return registry.peek("device", rawKey("device", raw))
                    .or(() -> registry.peek("cluster", rawKey("cluster", raw)))
                    .or(() -> registry.peek("domain", rawKey("domain", raw)))
                    .orElse(null);
        } catch (RuntimeException unavailable) {
            // The registry could not be read: the keyed token still masks the value, it only differs from an earlier name.
            return null;
        }
    }

    /**
     * Like {@link #maskDeviceName(String, String, String)}, but a name equal to the device's own management address
     * (a display fallback put it in the name column) is a gap too. The comparison is a trimmed, case-insensitive
     * string match, nothing more.
     */
    public String maskDeviceName(String rawDeviceName, String clusterMemberRef, String deviceId, String managementAddress) {
        if (rawDeviceName != null && managementAddress != null && !managementAddress.isBlank()
                && rawDeviceName.trim().equalsIgnoreCase(managementAddress.trim())) {
            return GAP;
        }
        return maskDeviceName(rawDeviceName, clusterMemberRef, deviceId);
    }

    public String maskDeviceName(String rawDeviceName, String clusterMemberRef) {
        if (rawDeviceName == null || rawDeviceName.isBlank()) {
            return rawDeviceName;
        }
        String trimmed = rawDeviceName.trim();
        if (UNKNOWN_HOST_TOKEN.matcher(trimmed).matches()) {
            return trimmed;
        }
        if (isNotAHostname(trimmed)) {
            return GAP;
        }
        String key = trimmed + "::" + (clusterMemberRef != null ? clusterMemberRef.trim() : "");
        String masked = deviceCache.computeIfAbsent(key, k -> computeDeviceName(trimmed, clusterMemberRef));
        registerTextName(trimmed, masked);
        return masked;
    }

    /**
     * The device's own pseudonym, unique per device. {@link #maskDeviceName(String, String)} derives a name from the
     * hostname and cluster reference alone, so two devices with the same inputs share it: a Cisco ASA failover pair
     * replicates one hostname onto both units, and a member's {@code -M1}/{@code -M2} ordinal is read from the
     * hostname suffix (or a keyed hash of it). With the device ID and a {@link MaskingDeviceDirectory}, the oldest
     * device of such a group keeps the shared name and every later one gets a deterministic disambiguator: the
     * lowest member ordinal free in its cluster, or the next free standalone name from the keyed registry walk. A
     * device whose name was already unique keeps it unchanged; so does any call without a device ID.
     */
    public String maskDeviceName(String rawDeviceName, String clusterMemberRef, String deviceId) {
        String base = maskDeviceName(rawDeviceName, clusterMemberRef);
        if (deviceId == null || deviceId.isBlank() || deviceDirectory == null || base == null || isGap(base)) {
            return base;
        }
        DeviceNameOverride override = disambiguation().get(deviceId.trim());
        // The override belongs to the device's own hostname only: a certificate CN or any other name beside the
        // same device ID keeps its own pseudonym.
        return override != null && override.hostname().equals(rawDeviceName.trim()) ? override.pseudonym() : base;
    }

    /**
     * A device a manager lists but neXus does not hold (a FortiManager's FortiGates, a Management Center's ProxySGs,
     * an Infoblox grid's members) as {@code MD-WORD-0n}: its own prefix family, so it never reads as a virtual
     * system ({@code VS-...}). Keyed, deterministic and unique like device names (UI review 2026-10-18, P2-3B).
     */
    public String maskManagedDeviceName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return rawName;
        }
        String trimmed = rawName.trim();
        if (isNotAHostname(trimmed)) {
            return GAP;
        }
        String masked = managedCache.computeIfAbsent(trimmed.toUpperCase(java.util.Locale.ROOT), upper -> {
            byte[] hash = hmacSha256("MANAGED:" + upper);
            int dictIndex = (hash[0] & 0xFF) % DICTIONARY.size();
            int suffixNum = ((hash[1] & 0xFF) % 9) + 1;
            // The registry's 'domain' kind already holds arbitrary presentation labels in keyed namespaces
            // (policy labels do the same); the MD- prefix keeps these apart from DOM- names.
            String managedKey = "managed:" + rawKey("managed", trimmed);
            return registry.claim("domain", managedKey, candidates("MD", dictIndex, suffixNum, managedKey));
        });
        registerTextName(trimmed, masked);
        return masked;
    }

    private final Map<String, String> managedCache = new ConcurrentHashMap<>();

    /** Device IDs and the hostnames they show, oldest registration first; none in tests or without a database. */
    private volatile MaskingDeviceDirectory deviceDirectory;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setDeviceDirectory(MaskingDeviceDirectory deviceDirectory) {
        this.deviceDirectory = deviceDirectory;
        this.disambiguationAt = null;
    }

    private volatile org.springframework.beans.factory.ObjectProvider<FreeTextEstate> freeTextEstateProvider;
    private volatile FreeTextEstate freeTextEstate;

    /** Lazy: the estate dictionary needs this bean to build its device names, so it is looked up on first use. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setFreeTextEstate(org.springframework.beans.factory.ObjectProvider<FreeTextEstate> provider) {
        this.freeTextEstateProvider = provider;
    }

    /** Fixed estate (tests, and wiring without the device tables). */
    public void useFreeTextEstate(FreeTextEstate estate) {
        this.freeTextEstate = estate;
    }

    private FreeTextEstate freeTextEstate() {
        FreeTextEstate current = freeTextEstate;
        if (current == null && freeTextEstateProvider != null) {
            current = freeTextEstateProvider.getIfAvailable();
            freeTextEstate = current;
        }
        return current;
    }

    private record DeviceNameOverride(String hostname, String pseudonym) {
    }

    /** A new or renamed device is seen within this long; one directory read serves every response meanwhile. */
    private static final java.time.Duration DIRECTORY_TTL = java.time.Duration.ofSeconds(60);
    private volatile Map<String, DeviceNameOverride> disambiguation = Map.of();
    private volatile java.time.Instant disambiguationAt;

    private Map<String, DeviceNameOverride> disambiguation() {
        java.time.Instant at = disambiguationAt;
        java.time.Instant now = java.time.Instant.now();
        if (at != null && at.plus(DIRECTORY_TTL).isAfter(now)) {
            return disambiguation;
        }
        synchronized (this) {
            if (disambiguationAt != null && disambiguationAt.plus(DIRECTORY_TTL).isAfter(now)) {
                return disambiguation;
            }
            MaskingDeviceDirectory directory = deviceDirectory;
            List<MaskingDeviceDirectory.Entry> entries;
            try {
                entries = directory == null ? List.of() : directory.devices();
            } catch (RuntimeException unavailable) {
                // Without the directory a shared name stays shared (the state before this table existed); retry later.
                disambiguationAt = now.minus(DIRECTORY_TTL).plusSeconds(5);
                return disambiguation;
            }
            disambiguation = computeDisambiguation(entries);
            disambiguationAt = now;
            directoryLoaded = true;
            return disambiguation;
        }
    }

    private static final Pattern MEMBER_PSEUDONYM = Pattern.compile("^(FW-.+-M)(\\d+)$");

    private Map<String, DeviceNameOverride> computeDisambiguation(List<MaskingDeviceDirectory.Entry> entries) {
        Map<String, List<MaskingDeviceDirectory.Entry>> byBase = new java.util.LinkedHashMap<>();
        for (MaskingDeviceDirectory.Entry entry : entries) {
            if (entry == null || entry.deviceId() == null || entry.hostname() == null || entry.hostname().isBlank()) {
                continue;
            }
            String base = maskDeviceName(entry.hostname(), entry.clusterRef());
            if (base == null || isGap(base)) {
                continue;
            }
            byBase.computeIfAbsent(base, ignored -> new java.util.ArrayList<>()).add(entry);
        }
        java.util.Set<String> used = new java.util.HashSet<>(byBase.keySet());
        Map<String, DeviceNameOverride> overrides = new java.util.HashMap<>();
        byBase.forEach((base, group) -> {
            if (group.size() < 2) {
                return;
            }
            for (int rank = 0; rank < group.size(); rank++) {
                MaskingDeviceDirectory.Entry entry = group.get(rank);
                String pseudonym = rank == 0 ? base : disambiguate(base, entry.hostname().trim(), rank, used);
                used.add(pseudonym);
                // Every device of the group is listed, the oldest too: a response that masks its hostname without
                // the cluster reference would otherwise give both the same standalone name.
                overrides.put(entry.deviceId().trim(), new DeviceNameOverride(entry.hostname().trim(), pseudonym));
            }
        });
        return Map.copyOf(overrides);
    }

    private String disambiguate(String base, String hostname, int rank, java.util.Set<String> used) {
        Matcher member = MEMBER_PSEUDONYM.matcher(base);
        if (member.matches()) {
            for (int ordinal = 1; ordinal < 100; ordinal++) {
                String candidate = member.group(1) + ordinal;
                if (!used.contains(candidate)) {
                    return candidate;
                }
            }
        }
        String key = hostname.toUpperCase(java.util.Locale.ROOT) + "#" + rank;
        byte[] hash = hmacSha256("DEVICE:" + key);
        int dictIndex = (hash[0] & 0xFF) % DICTIONARY.size();
        int suffixNum = ((hash[1] & 0xFF) % 9) + 1;
        String deviceKey = rawKey("device", key);
        List<String> walk = candidates("FW", dictIndex, suffixNum, deviceKey).stream().filter(c -> !used.contains(c)).toList();
        return registry.claim("device", deviceKey, walk.isEmpty() ? List.of(base + "-" + (rank + 1)) : walk);
    }

    /** A management domain (CMA) name as a stable, unique pseudonym ({@code DOM-TANGO-04}). */
    public String maskDomainName(String rawDomainName) {
        if (rawDomainName == null || rawDomainName.isBlank()) {
            return rawDomainName;
        }
        String trimmed = rawDomainName.trim();
        String masked = domainCache.computeIfAbsent(trimmed.toUpperCase(java.util.Locale.ROOT), upper -> {
            byte[] hash = hmacSha256("DOMAIN:" + upper);
            int dictIndex = (hash[0] & 0xFF) % DICTIONARY.size();
            int suffixNum = ((hash[1] & 0xFF) % 9) + 1;
            String domainKey = rawKey("domain", trimmed);
            return registry.claim("domain", domainKey, candidates("DOM", dictIndex, suffixNum, domainKey));
        });
        registerTextName(trimmed, masked);
        return masked;
    }

    private final Map<String, String> domainCache = new ConcurrentHashMap<>();

    public String maskVirtualSystem(String rawVsName, String parentRef) {
        if (rawVsName == null || rawVsName.isBlank()) {
            return rawVsName;
        }
        String key = rawVsName.trim() + "::" + (parentRef != null ? parentRef.trim() : "");
        String masked = vsCache.computeIfAbsent(key, k -> computeVsName(rawVsName.trim(), parentRef));
        registerTextName(rawVsName.trim(), masked);
        return masked;
    }

    /**
     * Replaces known raw hostnames, cluster names, and VS names in free-form text.
     */
    /** A serial number as a stable, keyed pseudonym ({@code SN-} + 10 hex) -- comparable across screens, never the value. */
    /** Exact, case-sensitive policy labels; native identity formatting is never normalized. */
    public String maskPolicyName(String namespace, String value) {
        if (value == null || value.isEmpty()) return value;
        byte[] hash = hmacSha256("POLICY:" + namespace.length() + ":" + namespace + value);
        String rawKey = "policy:" + java.util.HexFormat.of().formatHex(hash, 0, 16);
        return policyCache.computeIfAbsent(rawKey, ignored -> {
            String prefix = switch (namespace) {
                case "policy" -> "POL";
                case "rule", "uuid" -> "RULE";
                case "address" -> "ADDR";
                case "group", "address-group", "service-group", "application-group", "time-group" -> "GRP";
                case "service" -> "SVC";
                case "application" -> "APP";
                case "tag" -> "TAG";
                case "zone" -> "ZONE";
                default -> namespace.startsWith("profile-setting") ? "PROF" : "OBJ";
            };
            int word = (hash[0] & 0xff) % DICTIONARY.size();
            int number = (((hash[1] & 0xff) << 8) | (hash[2] & 0xff)) % 9999 + 1;
            List<String> choices = new java.util.ArrayList<>();
            for (int i = 0; i < 64; i++) choices.add(String.format("%s-%s-%02d", prefix,
                    DICTIONARY.get(word), (number + i - 1) % 9999 + 1));
            // Keyed fallback retains the original identity space if all short candidates are occupied.
            choices.add(prefix + "-" + java.util.HexFormat.of().formatHex(hash, 0, 8)
                    + "-" + java.util.HexFormat.of().formatHex(hash, 8, 16));
            // Existing domain registry permits arbitrary presentation labels; the keyed namespace separates claims.
            return registry.claim("domain", rawKey, choices);
        });
    }

    private final Map<String, String> policyCache = new ConcurrentHashMap<>();

    /**
     * The label {@link #maskPolicyName} has already handed out in this process for this value, or empty; never claims a
     * registry entry and never computes a new label. Path analysis (PO record 2026-11-03 D-3, condition 4) compares
     * aiview's masked ingress interface with it, so a resolution has no side effect.
     */
    public java.util.Optional<String> peekPolicyName(String namespace, String value) {
        if (namespace == null || value == null || value.isEmpty()) return java.util.Optional.empty();
        byte[] hash = hmacSha256("POLICY:" + namespace.length() + ":" + namespace + value);
        return java.util.Optional.ofNullable(policyCache.get("policy:" + java.util.HexFormat.of().formatHex(hash, 0, 16)));
    }

    /** {@code SN-} + 10 hex: the single implementation is {@link IdentityTokens#serial}, shared with the Data Sanitizer. */
    public String maskSerial(String rawSerial) {
        return identityTokens.serial(rawSerial);
    }

    /**
     * A value carried in packet payload (HTTP host or path segment, TLS SNI, SIP Call-ID, DNS question, vendor trailer
     * text) as a stable keyed token: {@code KIND-} + 10 upper-case hex of the HMAC, like {@link #maskSerial}. No
     * registry claim: captures can hold many thousands of distinct values, and a 40-bit keyed hash keeps them
     * distinct without a database round trip per value. The same value always gives the same token.
     */
    public String maskPayloadToken(String kind, String raw) {
        return identityTokens.payload(kind, raw);
    }

    /**
     * One compiled alternation of whole name tokens (never short or numeric names), longest first,
     * rebuilt only when the dictionary grew. Measured 2026-09-22: copying and sorting the whole dictionary and replacing name by name for every string field made an aiview /devices response
     * ~4x slower than the same response unmasked.
     */
    private record KnownNames(long version, java.util.regex.Pattern pattern) {
    }

    /** Version and pattern are published together: a reader never pairs a new version with the previous pattern. */
    private volatile KnownNames knownNames;

    /**
     * Bumped, under {@link #knownNamesLock}, immediately before a new name (or a changed pseudonym) is put into
     * {@link #rawNameToPseudonym}. It is the dictionary's version; the map's size is not (2026-12-09 root cause: a
     * {@code ConcurrentHashMap} counts a key after linking it, so two different key sets can read the same size, and a
     * pattern built while another thread's put was half done was reused for a thread whose own, already returned
     * registration it did not hold -- the registered name came out raw).
     */
    private final java.util.concurrent.atomic.AtomicLong namesVersion = new java.util.concurrent.atomic.AtomicLong();

    /**
     * Held for a first registration and for a pattern rebuild, never on the masking path. A rebuild under it sees the
     * dictionary and the version as one consistent pair: no registration is half done while it runs. Leaf lock: nothing
     * is called out of it.
     */
    private final Object knownNamesLock = new Object();

    private static final Pattern MINTED_PSEUDONYM = Pattern.compile(
            "^(?:FW|CLS|VS|DOM|MD|POL|RULE|ADDR|GRP|SVC|APP|TAG|ZONE|PROF|OBJ)-[A-Z]+-(?:\\d{2,4}|M\\d{1,2})(?:-(?:M\\d{1,2}|\\d{2,4}))?$");

    private java.util.regex.Pattern knownNamesPattern() {
        // Version first, then the published snapshot. A thread whose registration has returned has bumped the version
        // (to at most the value read here), so a snapshot at that very version was built after its put: the bump and
        // the put happen together under the lock the rebuild also takes.
        long version = namesVersion.get();
        KnownNames current = knownNames;
        if (current != null && version == current.version()) {
            return current.pattern();
        }
        synchronized (knownNamesLock) {
            version = namesVersion.get();
            current = knownNames;
            if (current != null && version == current.version()) {
                return current.pattern();
            }
            java.util.List<String> names = rawNameToPseudonym.keySet().stream()
                    .sorted((a, b) -> Integer.compare(b.length(), a.length())).toList();
            java.util.regex.Pattern compiled = names.isEmpty() ? null
                    : java.util.regex.Pattern.compile("(?<![A-Za-z0-9])(?:"
                            + names.stream().map(java.util.regex.Pattern::quote)
                                    .collect(java.util.stream.Collectors.joining("|"))
                            + ")(?![A-Za-z0-9])");
            knownNames = new KnownNames(version, compiled);
            return compiled;
        }
    }

    public String maskText(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }
        // Fail closed on a cold process: a device directory that was configured but never read, or an estate dictionary
        // that never loaded, would leave hostnames, serials and user names in the text. After one successful load a
        // failed refresh keeps the previous state. Only masked (aiview) paths call this method.
        if (deviceDirectory != null) {
            disambiguation();
            if (!directoryLoaded) {
                warnUnavailable("device directory");
                return FreeTextEstate.UNAVAILABLE;
            }
        }
        String named = maskKnownNames(text);
        FreeTextEstate estate = freeTextEstate();
        if (estate == null) return named;
        return estate.mask(named);
    }

    private static final System.Logger LOG = System.getLogger(TopologyNamePseudonymizer.class.getName());
    private volatile boolean directoryLoaded;
    private final java.util.concurrent.atomic.AtomicLong lastUnavailableWarning = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong unavailableCount = new java.util.concurrent.atomic.AtomicLong();

    /** Counts only, at most once per 10 s. */
    private void warnUnavailable(String source) {
        long n = unavailableCount.incrementAndGet();
        long now = System.nanoTime();
        long last = lastUnavailableWarning.get();
        if ((last == 0 || now - last > 10_000_000_000L) && lastUnavailableWarning.compareAndSet(last, now == 0 ? 1 : now)) {
            LOG.log(System.Logger.Level.WARNING,
                    "free text withheld, {0} never loaded since start; withheld so far={1}", source, n);
        }
    }

    private String maskKnownNames(String text) {
        // Masking audit 2026-11-15: a name enters the text dictionary only when a response first masks it as a name, so
        // after a restart (or on the first row of a page) a hostname inside free text -- a job's terminal reason, an
        // approval's reason -- went out raw. Every registered device's hostname is known before any text is masked; the
        // directory read is cached for DIRECTORY_TTL and a failed read keeps the earlier state.
        if (deviceDirectory != null) {
            disambiguation();
        }
        java.util.regex.Pattern pattern = knownNamesPattern();
        if (pattern == null) {
            return text;
        }
        java.util.regex.Matcher matcher = pattern.matcher(text);
        if (!matcher.find()) {
            return text;
        }
        StringBuilder out = new StringBuilder();
        do {
            String replacement = insideMintedPseudonym(text, matcher.start(), matcher.end())
                    ? matcher.group()
                    : rawNameToPseudonym.getOrDefault(matcher.group(), matcher.group());
            matcher.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(replacement));
        } while (matcher.find());
        matcher.appendTail(out);
        return out.toString();
    }

    private boolean insideMintedPseudonym(String text, int matchStart, int matchEnd) {
        int a = matchStart;
        while (a > 0 && isTokenOrHyphen(text.charAt(a - 1))) {
            a--;
        }
        int b = matchEnd;
        while (b < text.length() && isTokenOrHyphen(text.charAt(b))) {
            b++;
        }
        if (a == matchStart && b == matchEnd) {
            return false;
        }
        String enclosing = text.substring(a, b);
        if (UNKNOWN_HOST_TOKEN.matcher(enclosing).matches()) {
            return true;
        }
        // A real estate name can have the shape of a pseudonym (FW-DC-01): a token registered as a raw name is never
        // protected by its shape, only a token that was actually issued as a pseudonym is.
        if (rawNameToPseudonym.containsKey(enclosing)) {
            return mintedPseudonyms.contains(enclosing);
        }
        // The shape protects a pseudonym issued elsewhere (another process, before a restart), never a real name that
        // itself has that shape: FW-DC-01 followed by -02 or -M1 is still the real name FW-DC-01.
        return mintedPseudonyms.contains(enclosing) || OVERFLOW_NAME.matcher(enclosing).matches()
                || (MINTED_PSEUDONYM.matcher(enclosing).matches()
                        && !MINTED_PSEUDONYM.matcher(text.substring(matchStart, matchEnd)).matches());
    }

    private static boolean isTokenOrHyphen(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    }

    private String computeClusterName(String raw) {
        byte[] hash = hmacSha256("CLUSTER:" + raw.toUpperCase());
        int dictIndex = (hash[0] & 0xFF) % DICTIONARY.size();
        int suffixNum = ((hash[1] & 0xFF) % 9) + 1;
        String clusterKey = rawKey("cluster", raw);
        return registry.claim("cluster", clusterKey, candidates("CLS", dictIndex, suffixNum, clusterKey));
    }

    private String computeDeviceName(String rawDeviceName, String clusterMemberRef) {
        // maskDeviceName filters first; this keeps the minting step itself from ever naming a non-hostname.
        if (isNotAHostname(rawDeviceName)) {
            return GAP;
        }
        if (clusterMemberRef != null && !clusterMemberRef.isBlank()) {
            String maskedCluster = maskClusterName(clusterMemberRef);
            String base = maskedCluster.startsWith("CLS-") ? maskedCluster.substring(4) : maskedCluster;
            String ordinal = extractMemberOrdinal(rawDeviceName);
            return String.format("FW-%s-M%s", base, ordinal);
        }
        byte[] hash = hmacSha256("DEVICE:" + rawDeviceName.toUpperCase());
        int dictIndex = (hash[0] & 0xFF) % DICTIONARY.size();
        int suffixNum = ((hash[1] & 0xFF) % 9) + 1;
        String deviceKey = rawKey("device", rawDeviceName);
        return registry.claim("device", deviceKey, candidates("FW", dictIndex, suffixNum, deviceKey));
    }

    private String computeVsName(String rawVsName, String parentRef) {
        String baseParent;
        if (parentRef != null && !parentRef.isBlank()) {
            if (parentRef.contains("CLS") || parentRef.contains("cls") || clusterCache.containsKey(parentRef.trim())) {
                String masked = maskClusterName(parentRef);
                baseParent = masked.startsWith("CLS-") ? masked.substring(4) : masked;
            } else {
                String masked = maskDeviceName(parentRef, null);
                baseParent = masked.startsWith("FW-") ? masked.substring(3) : masked;
            }
        } else {
            baseParent = "SEC";
        }
        byte[] hash = hmacSha256("VS:" + rawVsName.toUpperCase());
        int suffixNum = ((hash[0] & 0xFF) % 99) + 1;
        return String.format("VS-%s-%02d", baseParent, suffixNum);
    }

    private String extractMemberOrdinal(String deviceName) {
        Matcher matcher = MEMBER_ORDINAL_PATTERN.matcher(deviceName.trim());
        if (matcher.find()) {
            String group1 = matcher.group(1);
            if (group1 != null) return group1;
            String group2 = matcher.group(2);
            if (group2 != null) return group2;
            String group3 = matcher.group(3);
            if (group3 != null) return group3;
            String full = matcher.group(0).toLowerCase();
            if (full.contains("aa")) return "1";
            if (full.contains("bb")) return "2";
        }
        byte[] hash = hmacSha256("ORDINAL:" + deviceName);
        return String.valueOf(((hash[0] & 0xFF) % 2) + 1);
    }

    private byte[] hmacSha256(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
