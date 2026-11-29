package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Seeded tree oracle for {@link PrivacyMaskingResponseBodyAdvice#maskObject} and {@code beforeBodyWrite} (backlog
 * {@code aiview_masking_leak_audit}; AGENTS.md "Mandatory AIView inspection and post-parsing masking law"). The three text
 * maskers have their own oracles; this one attacks the layer above them, which decides per KEY and per VALUE SHAPE what
 * is masked.
 *
 * <p>Method: three fixed seeds each generate {@value #TREES_PER_SEED} JSON-like trees (depth up to 5; maps, lists, sets,
 * arrays, strings, numbers, booleans, nulls) and plant synthetic raw values in them: IPv4 literals (192.0.2.x,
 * 198.51.100.x), IPv6 literals (2001:db8::/32), hostnames registered through the pseudonymizer the way a response
 * registers them, and serial-like tokens registered the way production does (the estate dictionary behind
 * {@link FreeTextEstate}; secret-shaped values are built at run time, never written as literals). Keys come from three
 * pools: every key spelled in the {@code maskMap} switch, unknown keys (default branch) and near-miss spellings of the
 * first pool (default branch, masked as text). The masked tree is serialised with Jackson and the whole JSON text is
 * searched; failures name the seed, the tree number, the planted kind, the path and the shape, never the value.</p>
 *
 * <p>Documented pass-through (not a leak): a scalar under a key of the pass-through set (product facts, opaque ids, closed
 * vocabularies) keeps its value; a list of scalars under such a key is pinned by the {@code OBSERVED_} tests (a PO
 * question); a nested map or a list holding containers under such a key is masked like any other value.</p>
 */
class PrivacyMaskingResponseBodyAdviceTreeOracleTest {

    private static final byte[] KEY = "advice-oracle-key-0123456789abcd".getBytes(StandardCharsets.UTF_8);
    private static final long POOL_SEED = 1095L;
    private static final long[] SEEDS = {20261129L, 20261130L, 20261201L};
    private static final int TREES_PER_SEED = 400;
    private static final int MAX_DEPTH = 5;
    private static final int FLOOR_TREES = 300;
    private static final int FLOOR_SHAPE = 20;
    private static final int FLOOR_KIND = 20;
    private static final String REDACTED_PATH = "[REDACTED_PATH]";
    private static final ObjectMapper JSON = new ObjectMapper();

    // ---------------------------------------------------------------------------------------------------------------
    // Pool 1: every key spelled in the maskMap switch of PrivacyMaskingResponseBodyAdvice, copied by hand (the source
    // file is never read at test time). Grouped by what the branch does with a value.
    // ---------------------------------------------------------------------------------------------------------------

    /** Documented pass-through: product facts, opaque ids, closed vocabularies (a scalar keeps its value verbatim). */
    private static final List<String> PASS_KEYS = List.of(
            "presented_fingerprint", "expected_fingerprint_prefix",
            "platform", "hardware_type", "hypervisor", "software_version", "model", "platform_family",
            "snapshot_id", "node_id", "segment_id", "attachment_id", "conflict_id", "override_id", "peer_device_id",
            "active_member_device_id", "from_node_id", "to_node_id", "node_ids", "member_device_ids", "node_kind",
            "segment_kind", "conflict_kind", "resolution", "link_kind", "override_action", "reason_code",
            "override_status", "no_match_reason", "flags",
            "device_id", "unitId", "unit_id", "clusterId", "cluster_id", "runId", "run_id", "approvalId", "approval_id",
            "jobId", "job_id", "preview_id", "previewId", "target_device_id", "member_device_id", "memberDeviceId",
            "case_id", "point_id", "capture_id", "interface_id", "ingress_interface_id", "egress_interface_id",
            "policy_id", "rule_id", "section_id", "nat_point_a", "nat_point_b", "previous_request_id",
            "retry_request_id",
            "status", "inventory_status", "policy_status", "action", "proto", "side", "hold_reasons", "retry_outcome",
            "not_started_summary", "collection_window_ends_at", "health_state");

    /** Branches that mask a String by kind and (before the fix) returned any other value as it was. */
    private static final List<String> STRING_ONLY_KEYS = List.of(
            "mac_address", "zone", "source_zone", "destination_zone", "ingress_zone", "egress_zone",
            "routing_context", "table", "interface_name", "ingress_interface_name", "egress_interface_name",
            "vendor_interface", "egress_interface", "egressInterface", "policy_name", "rule_name", "section_name",
            "route_name", "routeName", "cluster_member_ref", "domain", "qname", "sni", "file", "virtual_system",
            "member", "serial_number", "created_by_actor_fingerprint", "updated_by",
            "terminal_reason", "latest_job_terminal_reason", "peer_follow_reason", "observed_value", "observedValue",
            "message", "command_text", "commandText", "detail");

    /** Branches that already read a List or a Map of their own kind. */
    private static final List<String> LIST_AWARE_KEYS = List.of(
            "observed_macs", "matched_source_objects", "matched_destination_objects", "matched_service_objects",
            "member_macs", "member_zones", "hostname", "subject_cn", "issuer_cn", "device", "point_label",
            "capture_name", "target_label", "member_label", "prefilter_excluded", "prefilter_excluded_by_file",
            "affected_devices", "target_devices", "virtual_systems", "health_messages");

    private static final List<String> ADDRESS_KEYS = List.of(
            "address", "management_ip", "network", "ip_addresses", "destination", "next_hop", "gateway", "addresses",
            "secondary_addresses", "alternate_addresses", "ipv6_addresses", "src", "dst", "client_ip", "server_ip",
            "client_cidrs", "source_cidr", "answers", "observed_addresses", "matched_addresses", "interface_addresses",
            "pre_nat_src", "pre_nat_dst", "post_nat_src", "post_nat_dst", "translated_src", "translated_dst",
            "assumed_subnet", "destination_prefix", "selected_prefix", "next_hop_ip", "representative_host",
            "selectedPrefix", "nextHopIp", "representativeHost");

    /** Text branches (title, fixed_text, version and source_url pass only on an advisory row, see the pinned test). */
    private static final List<String> TEXT_KEYS = List.of("context", "path", "title", "fixed_text", "version", "source_url");

    /** Keys whose value is dropped: the key stays, the value becomes null or a redaction marker. */
    private static final List<String> REDACT_KEYS = List.of("prefix", "payload_hex", "override_note", "folder");

    // Pool 2: keys that fall to the default branch.
    private static final List<String> UNKNOWN_KEYS = List.of("items", "rows", "children", "payload", "labels", "owner",
            "remark", "tags", "attributes", "peer", "source", "target", "info", "extra", "value", "name",
            "description", "comment", "entries", "evidence");

    // Pool 3: near-miss spellings (case variants, camelCase / snake_case swaps) of pool 1: none is a switch key, so each
    // must fall to the default branch and still be masked as text.
    private static final List<String> NEAR_MISS_KEYS = List.of(
            "Hostname", "HOSTNAME", "hostName", "serialNumber", "SerialNumber", "Serial_Number", "managementIp",
            "management_IP", "Management_Ip", "managementIP", "macAddress", "MAC_ADDRESS", "interfaceName",
            "InterfaceName", "policyName", "ruleName", "clusterMemberRef", "Cluster_Member_Ref", "Address",
            "IP_ADDRESSES", "ipAddresses", "nextHop", "Next_Hop", "sourceZone", "Zone", "virtualSystem",
            "VirtualSystem", "Member", "Domain", "File", "Device", "terminalReason", "Terminal_Reason", "Message",
            "Detail", "targetDevices", "affectedDevices", "DeviceId", "deviceID", "Status", "Platform",
            "softwareVersion", "Software_Version", "updatedBy", "createdByActorFingerprint", "Folder", "Prefix",
            "Payload_Hex", "overrideNote", "Override_Note");

    /** Maps whose keys are data (member names, capture file names), not field names: the branch masks the keys. */
    private static final Set<String> DATA_KEYED = Set.of("member_macs", "member_zones", "prefilter_excluded",
            "prefilter_excluded_by_file");
    private static final Set<String> PASS = Set.copyOf(PASS_KEYS);
    private static final Set<String> REDACT = Set.copyOf(REDACT_KEYS);
    private static final Set<String> STRING_ONLY = Set.copyOf(STRING_ONLY_KEYS);
    private static final Set<String> STRUCTURAL = structuralKeys();

    private static Set<String> structuralKeys() {
        Set<String> all = new HashSet<>();
        for (List<String> pool : List.of(PASS_KEYS, STRING_ONLY_KEYS, LIST_AWARE_KEYS, ADDRESS_KEYS, TEXT_KEYS,
                REDACT_KEYS, UNKNOWN_KEYS, NEAR_MISS_KEYS)) {
            all.addAll(pool);
        }
        return all;
    }

    private static final List<String> FILLERS = List.of("link down", "peer", "ok", "step 3", "retry", "on", "via",
            "failed", "reason", "2026");
    private static final List<String> SEPARATORS = List.of(" ", ", ", " | ", "; ", " -> ");
    private static final List<String> WORDS = List.of("edge", "core", "lab", "dmz", "wan", "branch", "hub", "spoke");

    // ---------------------------------------------------------------------------------------------------------------
    // Planted values
    // ---------------------------------------------------------------------------------------------------------------

    enum PlantKind { HOST, SERIAL, IPV4, IPV6 }

    private record Plant(PlantKind kind, String path, String shape, boolean allowed) {
    }

    private PrivacyMaskingResponseBodyAdvice advice;
    private TopologyNamePseudonymizer pseudonymizer;
    private HttpServletRequest httpRequest;
    private ServletServerHttpRequest serverRequest;
    private Map<PlantKind, List<String>> pools;
    private Map<String, Pattern> boundary;

    @BeforeEach
    void setUp() {
        SubnetPreservingIpMasker ipMasker = new SubnetPreservingIpMasker(KEY);
        pseudonymizer = new TopologyNamePseudonymizer(KEY);
        advice = new PrivacyMaskingResponseBodyAdvice(ipMasker, pseudonymizer);
        httpRequest = mock(HttpServletRequest.class);
        serverRequest = mock(ServletServerHttpRequest.class);
        when(serverRequest.getServletRequest()).thenReturn(httpRequest);
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);

        pools = new EnumMap<>(PlantKind.class);
        Random pool = new Random(POOL_SEED);
        List<String> hosts = new ArrayList<>();
        String[] prefixes = {"edge-", "fw-tango-", "FW-LAB", "lab-core-"};
        String[] suffixes = {".example.invalid", "", "-A", ".lab.invalid"};
        for (int i = 0; i < 120; i++) {
            hosts.add(prefixes[i % 4] + String.format("%03d", i) + suffixes[i % 4]);
        }
        List<String> serials = new ArrayList<>();
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        Set<String> seen = new HashSet<>();
        while (serials.size() < 120) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4; i++) sb.append(letters.charAt(pool.nextInt(letters.length())));
            for (int i = 0; i < 8; i++) sb.append(pool.nextInt(10));
            if (seen.add(sb.toString())) serials.add(sb.toString());
        }
        List<String> v4 = new ArrayList<>();
        for (int i = 10; i < 100; i++) {
            v4.add("192.0.2." + i);
            v4.add("198.51.100." + i);
        }
        List<String> v6 = new ArrayList<>();
        for (int i = 1; i <= 100; i++) {
            v6.add(String.format("2001:db8:%04x::%04x", i * 7, i));
        }
        pools.put(PlantKind.HOST, hosts);
        pools.put(PlantKind.SERIAL, serials);
        pools.put(PlantKind.IPV4, v4);
        pools.put(PlantKind.IPV6, v6);

        // Hostnames register the way a response registers them: through the pseudonymizer, five kinds in turn.
        for (int i = 0; i < hosts.size(); i++) {
            String raw = hosts.get(i);
            switch (i % 5) {
                case 0 -> pseudonymizer.maskDeviceName(raw, null);
                case 1 -> pseudonymizer.maskClusterName(raw);
                case 2 -> pseudonymizer.maskVirtualSystem(raw, null);
                case 3 -> pseudonymizer.maskDomainName(raw);
                default -> pseudonymizer.maskManagedDeviceName(raw);
            }
        }
        // Serials reach free text through the estate dictionary (hostnames through the device directory); wire it.
        List<EstateIdentity> estate = new ArrayList<>();
        for (String serial : serials) estate.add(new EstateIdentity(EstateIdentity.Kind.SERIAL, serial, null));
        pseudonymizer.useFreeTextEstate(new FreeTextEstate(new EstateDictionarySource(KEY, () -> estate, Duration.ofDays(1))));

        boundary = new LinkedHashMap<>();
        for (String raw : hosts) boundary.put(raw, Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])"));
        for (String raw : serials) boundary.put(raw, Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])"));
        for (String raw : v4) boundary.put(raw, Pattern.compile("(?<![0-9])" + Pattern.quote(raw) + "(?![0-9])"));
        for (String raw : v6) boundary.put(raw, Pattern.compile("(?<![0-9A-Fa-f:])" + Pattern.quote(raw) + "(?![0-9A-Fa-f:])"));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Tree generator
    // ---------------------------------------------------------------------------------------------------------------

    private final class TreeBuilder {
        final Random r;
        final Map<String, Plant> planted = new LinkedHashMap<>();
        final Set<String> used = new HashSet<>();
        final Map<String, Integer> shapes = new TreeMap<>();
        final Map<PlantKind, Integer> kinds = new EnumMap<>(PlantKind.class);
        int nodes;
        int depthReached;

        TreeBuilder(Random r) {
            this.r = r;
        }

        <T> T pick(List<T> list) {
            return list.get(r.nextInt(list.size()));
        }

        String plant(String path, String shape, boolean allowed) {
            int roll = r.nextInt(100);
            PlantKind kind = roll < 30 ? PlantKind.HOST : roll < 60 ? PlantKind.IPV4 : roll < 75 ? PlantKind.IPV6 : PlantKind.SERIAL;
            return plant(kind, path, shape, allowed);
        }

        String plant(PlantKind kind, String path, String shape, boolean allowed) {
            List<String> pool = pools.get(kind);
            for (int attempt = 0; attempt < 30; attempt++) {
                String raw = pool.get(r.nextInt(pool.size()));
                if (used.add(raw)) {
                    planted.put(raw, new Plant(kind, path, shape, allowed));
                    shapes.merge(shape, 1, Integer::sum);
                    kinds.merge(kind, 1, Integer::sum);
                    return raw;
                }
            }
            return "n/a";
        }

        /** A String leaf: a planted value alone, with filler text, or two planted values in one sentence. */
        String leaf(String path, String shape, boolean allowed) {
            int m = r.nextInt(100);
            if (m < 55) return plant(path, shape, allowed);
            if (m < 75) return pick(FILLERS) + pick(SEPARATORS) + plant(path, shape, allowed);
            if (m < 90) return plant(path, shape, allowed) + pick(SEPARATORS) + pick(FILLERS);
            return plant(path, shape, allowed) + pick(SEPARATORS) + plant(path, shape, allowed);
        }

        /** A map keyed by planted values (a hostname- or address-keyed map). */
        Map<String, Object> keyedMap(int depth, String path, String shape) {
            Map<String, Object> out = new LinkedHashMap<>();
            int n = 1 + r.nextInt(3);
            for (int i = 0; i < n; i++) {
                PlantKind kind = pick(List.of(PlantKind.HOST, PlantKind.IPV4, PlantKind.IPV6, PlantKind.SERIAL));
                String k = plant(kind, path + ".<key>", "map-key", false);
                if (k.equals("n/a") || out.containsKey(k)) continue;
                Object v = depth + 1 >= MAX_DEPTH ? (Object) r.nextInt(100) : value(null, depth + 1, path + ".<key>", shape);
                if (kind == PlantKind.IPV4 && r.nextInt(4) == 0) {
                    // composite key: address with a port; the raw address was registered as planted
                    out.put(k + ":443", v);
                } else {
                    out.put(k, v);
                }
            }
            if (out.isEmpty()) out.put("items", 1);
            return out;
        }

        Map<String, Object> map(int depth, String path, String shape) {
            depthReached = Math.max(depthReached, depth);
            nodes++;
            Map<String, Object> out = new LinkedHashMap<>();
            if (r.nextInt(100) < 8) {
                return keyedMap(depth, path, shape);
            }
            int n = 1 + r.nextInt(5);
            for (int i = 0; i < n; i++) {
                String key = pickKey();
                if (out.containsKey(key)) continue;
                out.put(key, value(key, depth + 1, path + "." + key, shape));
            }
            return out;
        }

        String pickKey() {
            int m = r.nextInt(100);
            if (m < 24) return pick(PASS_KEYS);
            if (m < 46) return pick(STRING_ONLY_KEYS);
            if (m < 54) return pick(LIST_AWARE_KEYS);
            if (m < 66) return pick(ADDRESS_KEYS);
            if (m < 72) return pick(TEXT_KEYS);
            if (m < 77) return pick(REDACT_KEYS);
            if (m < 88) return pick(UNKNOWN_KEYS);
            return pick(NEAR_MISS_KEYS);
        }

        Object value(String key, int depth, String path, String shape) {
            nodes++;
            depthReached = Math.max(depthReached, depth);
            if (key != null && PASS.contains(key)) {
                return passValue(depth, path, shape);
            }
            if (key != null && key.startsWith("prefilter_excluded") && r.nextInt(100) < 70) {
                // a map keyed by capture file names (the branch registers each key as a name)
                return keyedMap(depth, path, shape);
            }
            boolean stringOnly = key != null && STRING_ONLY.contains(key);
            int m = r.nextInt(100);
            if (depth >= MAX_DEPTH) {
                return leafOrScalar(path, shape, m);
            }
            if (stringOnly) {
                if (m < 28) return leaf(path, shape, false);
                if (m < 64) {
                    List<Object> list = new ArrayList<>();
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++) list.add(leaf(path + "[" + i + "]", "string-only-list", false));
                    return list;
                }
                if (m < 90) {
                    Map<String, Object> map = new LinkedHashMap<>();
                    int n = 1 + r.nextInt(2);
                    for (int i = 0; i < n; i++) {
                        String k = pick(UNKNOWN_KEYS);
                        map.put(k, leaf(path + "." + k, "string-only-map", false));
                    }
                    return map;
                }
                return leafOrScalar(path, shape, 95);
            }
            if (m < 38) return leaf(path, shape, false);
            if (m < 52) return map(depth, path, shape);
            if (m < 62) {
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) list.add(leaf(path + "[" + i + "]", "list-element", false));
                return list;
            }
            if (m < 67) {
                List<Object> outer = new ArrayList<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) {
                    List<Object> inner = new ArrayList<>();
                    int k = 1 + r.nextInt(2);
                    for (int j = 0; j < k; j++) inner.add(leaf(path + "[" + i + "][" + j + "]", "list-of-lists", false));
                    outer.add(inner);
                }
                return outer;
            }
            if (m < 73) {
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) list.add(map(depth + 1, path + "[" + i + "]", shape));
                return list;
            }
            if (m < 80) {
                Set<Object> set = new LinkedHashSet<>();
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) set.add(leaf(path + "{" + i + "}", "set-element", false));
                return set;
            }
            if (m < 87) {
                int n = 1 + r.nextInt(3);
                Object[] array = new Object[n];
                for (int i = 0; i < n; i++) array[i] = leaf(path + "[" + i + "]", "array-element", false);
                return array;
            }
            if (m < 89) {
                ArrayDeque<Object> deque = new ArrayDeque<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) deque.add(leaf(path + "(" + i + ")", "deque-element", false));
                return deque;
            }
            return leafOrScalar(path, shape, 95);
        }

        Object leafOrScalar(String path, String shape, int m) {
            if (m < 60) return leaf(path, shape, false);
            return switch (r.nextInt(4)) {
                case 0 -> null;
                case 1 -> r.nextInt(1000);
                case 2 -> r.nextBoolean();
                default -> r.nextInt(1000) / 7.0;
            };
        }

        /** A value under a pass-through key: a scalar (planted values allowed), a list of scalars, or a container. */
        Object passValue(int depth, String path, String shape) {
            int m = r.nextInt(100);
            if (m < 40) return r.nextInt(2) == 0 ? plant(path, "pass-scalar", true) : "id-" + r.nextInt(100000);
            if (m < 52) return r.nextInt(3) == 0 ? null : r.nextBoolean() ? (Object) r.nextInt(500) : (Object) Boolean.TRUE;
            if (m < 66) {
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) {
                    list.add(r.nextInt(2) == 0 ? plant(path + "[" + i + "]", "pass-list-scalar", true) : "id-" + r.nextInt(1000));
                }
                return list;
            }
            if (depth >= MAX_DEPTH) return "id-" + r.nextInt(1000);
            if (m < 86) return map(depth, path, "pass-map");
            List<Object> list = new ArrayList<>();
            int n = 1 + r.nextInt(2);
            for (int i = 0; i < n; i++) {
                list.add(r.nextBoolean() ? map(depth + 1, path + "[" + i + "]", "pass-map")
                        : leaf(path + "[" + i + "]", "pass-list-mixed", false));
            }
            list.add(map(depth + 1, path + "[m]", "pass-map"));
            return list;
        }

        Map<String, Object> tree() {
            return map(0, "$", "plain");
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------------------------------------------------

    private static String json(Object o) {
        try {
            return JSON.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("tree is not serialisable: " + e.getClass().getSimpleName(), e);
        }
    }

    private static String typeName(Object o) {
        return o == null ? "null" : o.getClass().getSimpleName();
    }

    /** Structure: types, sizes, key sets and the pass-through scalars, positionally (maps keep their insertion order). */
    private static void walk(Object in, Object out, String key, String path, List<String> errors) {
        if (key != null && REDACT.contains(key)) {
            if (out != null && !REDACTED_PATH.equals(out)) errors.add(path + ": redaction key kept a value of type " + typeName(out));
            return;
        }
        if (in == null) {
            if (out != null) errors.add(path + ": null became " + typeName(out));
            return;
        }
        if (in instanceof Map<?, ?> m) {
            if (!(out instanceof Map<?, ?> om)) {
                errors.add(path + ": map became " + typeName(out));
                return;
            }
            if (m.size() != om.size()) {
                errors.add(path + ": map size " + m.size() + " became " + om.size());
                return;
            }
            Iterator<? extends Map.Entry<?, ?>> a = m.entrySet().iterator();
            Iterator<? extends Map.Entry<?, ?>> b = om.entrySet().iterator();
            while (a.hasNext()) {
                Map.Entry<?, ?> ie = a.next();
                Map.Entry<?, ?> oe = b.next();
                String ik = String.valueOf(ie.getKey());
                boolean structural = STRUCTURAL.contains(ik) && !(key != null && DATA_KEYED.contains(key));
                String ok = String.valueOf(oe.getKey());
                if (structural && !ik.equals(ok)) {
                    errors.add(path + ": structural key " + ik + " became " + (STRUCTURAL.contains(ok) ? ok : "<other>")
                            + " (in keys " + m.keySet().stream().map(k -> STRUCTURAL.contains(String.valueOf(k)) ? String.valueOf(k) : "<v>").toList() + ")");
                }
                walk(ie.getValue(), oe.getValue(), structural ? ik : null, path + (structural ? "." + ik : ".<key>"), errors);
            }
            return;
        }
        if (in instanceof Collection<?> || in instanceof Object[]) {
            List<?> inList = in instanceof Collection<?> c ? new ArrayList<>(c) : Arrays.asList((Object[]) in);
            if (!(out instanceof List<?> outList)) {
                errors.add(path + ": " + typeName(in) + " became " + typeName(out));
                return;
            }
            if (inList.size() != outList.size()) {
                errors.add(path + ": list length " + inList.size() + " became " + outList.size());
                return;
            }
            for (int i = 0; i < inList.size(); i++) walk(inList.get(i), outList.get(i), null, path + "[" + i + "]", errors);
            return;
        }
        if (in instanceof String s) {
            if (!(out instanceof String)) {
                errors.add(path + ": string became " + typeName(out));
            } else if (key != null && PASS.contains(key) && !s.equals(out)) {
                errors.add(path + ": pass-through scalar changed");
            }
            return;
        }
        boolean same = in.equals(out) || String.valueOf(in).equals(out);
        if (!same || (key != null && PASS.contains(key) && !in.equals(out))) {
            errors.add(path + ": " + typeName(in) + " scalar changed");
        }
    }

    private void checkLeaks(String json, TreeBuilder b, long seed, int tree, String route, List<String> leaks) {
        for (Map.Entry<String, Plant> e : b.planted.entrySet()) {
            Plant p = e.getValue();
            if (p.allowed()) continue;
            if (boundary.get(e.getKey()).matcher(json).find()) {
                leaks.add("seed=" + seed + " tree=" + tree + " route=" + route + " kind=" + p.kind() + " shape=" + p.shape()
                        + " path=" + p.path());
            }
        }
    }

    private static String summarize(List<String> findings) {
        Map<String, Integer> byShape = new TreeMap<>();
        for (String f : findings) {
            int at = f.indexOf("shape=");
            String shape = at < 0 ? "structure" : f.substring(at + 6, f.indexOf(' ', at));
            byShape.merge(shape, 1, Integer::sum);
        }
        return findings.size() + " findings by shape " + byShape + "; first: " + findings.subList(0, Math.min(8, findings.size()));
    }

    private void runSeed(long seed) {
        Random random = new Random(seed);
        List<String> leaks = new ArrayList<>();
        List<String> structure = new ArrayList<>();
        Map<String, Integer> shapeTotals = new TreeMap<>();
        Map<PlantKind, Integer> kindTotals = new EnumMap<>(PlantKind.class);
        int trees = 0;
        for (int i = 0; i < TREES_PER_SEED; i++) {
            TreeBuilder b = new TreeBuilder(random);
            Map<String, Object> tree = b.tree();
            trees++;
            b.shapes.forEach((k, v) -> shapeTotals.merge(k, v, Integer::sum));
            b.kinds.forEach((k, v) -> kindTotals.merge(k, v, Integer::sum));

            String before = json(tree);
            Object first = advice.maskObject(tree, null);
            Object second = advice.maskObject(tree, null);
            // property 4: the input is never mutated and the output is deterministic
            if (!before.equals(json(tree))) structure.add("seed=" + seed + " tree=" + i + ": input mutated");
            if (!json(first).equals(json(second))) structure.add("seed=" + seed + " tree=" + i + ": output not deterministic");

            checkLeaks(json(first), b, seed, i, "maskObject", leaks);
            List<String> walkErrors = new ArrayList<>();
            walk(tree, first, null, "$", walkErrors);
            for (String w : walkErrors) structure.add("seed=" + seed + " tree=" + i + " " + w);

            if (i % 4 == 0) {
                String beforeBody = json(tree);
                Object viaAdvice = advice.beforeBodyWrite(tree, null, null, null, serverRequest, null);
                if (!beforeBody.equals(json(tree))) structure.add("seed=" + seed + " tree=" + i + ": beforeBodyWrite mutated input");
                checkLeaks(json(viaAdvice), b, seed, i, "beforeBodyWrite", leaks);
            }
        }
        // Non-vacuity floors.
        assertThat(trees).as("trees for seed " + seed).isGreaterThanOrEqualTo(FLOOR_TREES);
        for (String shape : List.of("map-key", "set-element", "array-element", "string-only-list", "string-only-map",
                "pass-map", "list-of-lists", "list-element", "pass-scalar", "pass-list-scalar")) {
            assertThat(shapeTotals.getOrDefault(shape, 0)).as("shape " + shape + " for seed " + seed)
                    .isGreaterThanOrEqualTo(FLOOR_SHAPE);
        }
        for (PlantKind kind : PlantKind.values()) {
            assertThat(kindTotals.getOrDefault(kind, 0)).as("planted kind " + kind + " for seed " + seed)
                    .isGreaterThanOrEqualTo(FLOOR_KIND);
        }
        assertThat(leaks).as(leaks.isEmpty() ? "" : "leaks: " + summarize(leaks)).isEmpty();
        assertThat(structure).as(structure.isEmpty() ? "" : "structure: " + summarize(structure)).isEmpty();
    }

    @Test
    void seed20261129() {
        runSeed(SEEDS[0]);
    }

    @Test
    void seed20261130() {
        runSeed(SEEDS[1]);
    }

    @Test
    void seed20261201() {
        runSeed(SEEDS[2]);
    }

    @Test
    void keyPoolsAreDisjointWhereTheyMustBe() {
        // Pool 2 and pool 3 must really fall to the default branch: neither may repeat a spelled switch key.
        Set<String> spelled = new HashSet<>();
        for (List<String> pool : List.of(PASS_KEYS, STRING_ONLY_KEYS, LIST_AWARE_KEYS, ADDRESS_KEYS, TEXT_KEYS, REDACT_KEYS)) {
            spelled.addAll(pool);
        }
        assertThat(UNKNOWN_KEYS).doesNotContainAnyElementsOf(spelled);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(spelled);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(UNKNOWN_KEYS);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Permanent regressions: one case per leak the oracle proved (2026-11-29) and the outputs that must not change.
    // ---------------------------------------------------------------------------------------------------------------

    private String host(int i) {
        return pools.get(PlantKind.HOST).get(i);
    }

    private String ipv4(int i) {
        return pools.get(PlantKind.IPV4).get(i);
    }

    private String ipv6(int i) {
        return pools.get(PlantKind.IPV6).get(i);
    }

    private String serial(int i) {
        return pools.get(PlantKind.SERIAL).get(i);
    }

    private String masked(Object body) {
        return json(advice.maskObject(body, null));
    }

    private void assertNoneOf(String json, String... raws) {
        for (String raw : raws) {
            assertThat(boundary.get(raw).matcher(json).find()).as("a planted " + raw.length() + "-character value survived").isFalse();
        }
    }

    @Test
    void regression_mapKeyedByHostnameOrAddressMasksTheKeys() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(host(1), 1);
        body.put(ipv4(1), 2);
        body.put(ipv6(1), 3);
        body.put(ipv6(2), null);
        body.put(serial(1), "ok");
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(1), ipv4(1), ipv6(1), ipv6(2), serial(1));
        // two IPv6 keys redact to the same text: neither entry is lost
        assertThat(out).hasSize(5);
    }

    @Test
    void regression_setCollectionAndArrayElementsAreMasked() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", new LinkedHashSet<>(List.of(host(2), ipv4(2))));
        body.put("rows", new Object[] {host(3), List.of(ipv6(3))});
        body.put("labels", new ArrayDeque<>(List.of(serial(2))));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(2), ipv4(2), host(3), ipv6(3), serial(2));
        assertThat(out.get("items")).isInstanceOf(List.class);
        assertThat(((List<?>) out.get("items"))).hasSize(2);
        assertThat(out.get("rows")).isInstanceOf(List.class);
    }

    @Test
    void regression_stringOnlyBranchesMaskAListOrAMapByTheirKind() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("zone", List.of(host(4), "dmz-" + ipv4(4)));
        body.put("interface_name", Map.of("name", host(5)));
        body.put("policy_name", new LinkedHashSet<>(List.of(host(6))));
        body.put("serial_number", List.of(serial(3), serial(4)));
        body.put("mac_address", List.of("aa:bb:cc:dd:ee:ff", host(7)));
        body.put("domain", List.of(host(8)));
        body.put("member", Map.of("peer", host(9)));
        body.put("detail", Map.of("x", List.of(ipv6(4))));
        body.put("observed_macs", host(10));
        body.put("matched_source_objects", host(11));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(4), ipv4(4), host(5), host(6), serial(3), serial(4), host(7), host(8), host(9),
                ipv6(4), host(10), host(11));
        // the kind still applies to each element of a list
        assertThat(out.get("serial_number")).isEqualTo(List.of(pseudonymizer.maskSerial(serial(3)), pseudonymizer.maskSerial(serial(4))));
        assertThat(out.get("zone")).isEqualTo(List.of(pseudonymizer.maskPolicyName("zone", host(4)),
                pseudonymizer.maskPolicyName("zone", "dmz-" + ipv4(4))));
        assertThat(((List<?>) out.get("mac_address")).get(0)).isEqualTo("aa:bb:cc:**:**:**");
    }

    @Test
    void regression_addressBranchMasksANameBesideAnAddress() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("address", host(12) + " at " + ipv4(12));
        body.put("addresses", new LinkedHashSet<>(List.of(host(13) + " " + ipv4(13), ipv4(14))));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(12), ipv4(12), host(13), ipv4(13), ipv4(14));
        // a bare address keeps its relationship-preserving pseudonym
        assertThat(((List<?>) out.get("addresses")).get(1)).isEqualTo(advice.maskObject(Map.of("address", ipv4(14)), null) instanceof Map<?, ?> m
                ? m.get("address") : null);
    }

    @Test
    void regression_passThroughKeyMasksANestedContainer() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("platform", Map.of("detail", host(14), host(15), ipv4(15)));
        body.put("flags", List.of(Map.of("x", host(16)), "plain"));
        body.put("status", new LinkedHashSet<>(List.of(host(17))));
        body.put("job_id", new Object[] {ipv4(16)});
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(14), host(15), ipv4(15), host(16), host(17), ipv4(16));
    }

    @Test
    void regression_affectedDevicesMasksAMapItemAndKeepsScalarText() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("affected_devices", List.of(host(18), Map.of("n", host(19)), 7));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(18), host(19));
        List<?> list = (List<?>) out.get("affected_devices");
        assertThat(list.get(1)).isInstanceOf(Map.class);
        assertThat(list.get(2)).isEqualTo("7");
    }

    @Test
    void regression_nullValueKeepsNoRawNameAsKey() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(host(20), null);
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertNoneOf(json(out), host(20));
        assertThat(out).hasSize(1);
        assertThat(out.values().iterator().next()).isNull();
    }

    @Test
    void existingOutputsStayByteIdentical() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("zone", host(21));
        body.put("serial_number", serial(5));
        body.put("mac_address", "AA:BB:CC:DD:EE:FF");
        body.put("platform", "Synthetic Platform 1.2.3.4");
        body.put("model", 7);
        body.put("flags", List.of("a", "b", 3));
        body.put("status", "OK");
        body.put("hold_reasons", List.of("x"));
        body.put("folder", "/synthetic/path");
        body.put("prefix", "ab");
        body.put("override_note", "note");
        body.put("health_messages", List.of("peer at " + ipv4(22), 4));
        body.put("items", List.of(1, 2.5, true, "text"));
        body.put("name", null);
        body.put("address", ipv4(23));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(out.get("zone")).isEqualTo(pseudonymizer.maskPolicyName("zone", host(21)));
        assertThat(out.get("serial_number")).isEqualTo(pseudonymizer.maskSerial(serial(5)));
        assertThat(out.get("mac_address")).isEqualTo("aa:bb:cc:**:**:**");
        assertThat(out.get("platform")).isEqualTo("Synthetic Platform 1.2.3.4");
        assertThat(out.get("model")).isEqualTo(7);
        assertThat(out.get("flags")).isEqualTo(List.of("a", "b", 3));
        assertThat(out.get("status")).isEqualTo("OK");
        assertThat(out.get("hold_reasons")).isEqualTo(List.of("x"));
        assertThat(out.get("folder")).isEqualTo(REDACTED_PATH);
        assertThat(out.get("prefix")).isNull();
        assertThat(out.get("override_note")).isNull();
        assertThat((List<?>) out.get("health_messages")).hasSize(2);
        assertThat(((List<?>) out.get("health_messages")).get(1)).isEqualTo(4);
        assertThat(out.get("items")).isEqualTo(List.of(1, 2.5, true, "text"));
        assertThat(out.containsKey("name")).isTrue();
        assertThat(out.get("name")).isNull();
        assertThat(new ArrayList<Object>(out.keySet())).isEqualTo(new ArrayList<Object>(body.keySet()));
        // a null folder stays null (it is not a path)
        Map<String, Object> nullFolder = new LinkedHashMap<>();
        nullFolder.put("folder", null);
        assertThat(((Map<?, ?>) advice.maskObject(nullFolder, null)).get("folder")).isNull();
    }

    @Test
    void nonReplayViewerBodyIsReturnedUnchanged() {
        when(httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(false);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(host(24), new LinkedHashSet<>(List.of(host(25))));
        assertThat(advice.beforeBodyWrite(body, null, null, null, serverRequest, null)).isSameAs(body);
    }

    @Test
    void nearMissKeysFallToTheDefaultBranchAndAreMaskedAsText() {
        Map<String, Object> body = new LinkedHashMap<>();
        int i = 30;
        for (String key : NEAR_MISS_KEYS) {
            body.put(key, host(i % 100) + " " + ipv4(i % 100));
            i++;
        }
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(new ArrayList<Object>(out.keySet())).isEqualTo(new ArrayList<Object>(body.keySet()));
        String text = json(out);
        for (int j = 30; j < 30 + NEAR_MISS_KEYS.size(); j++) {
            assertNoneOf(text, host(j % 100), ipv4(j % 100));
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Pinned observations (not changed; each is a question for the Product Owner).
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void OBSERVED_listOfScalarStringsUnderAPassThroughKeyStaysVerbatim() {
        // PO question: a list of opaque ids or closed-vocabulary words under a pass-through key (flags, node_ids, hold_reasons)
        // is kept as it is, so a hostname placed in such a list would reach aiview; only a nested container is masked.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("flags", List.of(host(40)));
        body.put("hold_reasons", new ArrayList<>(List.of(ipv4(40))));
        String text = masked(body);
        assertThat(boundary.get(host(40)).matcher(text).find()).isTrue();
        assertThat(boundary.get(ipv4(40)).matcher(text).find()).isTrue();
    }

    @Test
    void OBSERVED_aStringUnderAPassThroughKeyStaysVerbatim() {
        // Documented pass-through (product facts, opaque ids, closed vocabularies): the value is the Product Owner's call.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("platform", host(41));
        body.put("device_id", serial(41));
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(out.get("platform")).isEqualTo(host(41));
        assertThat(out.get("device_id")).isEqualTo(serial(41));
    }

    @Test
    void OBSERVED_aValueTheMaskersDoNotKnowIsNotMaskedUnderAnUnspelledKey() {
        // PO question: a cold process (no registered name, no estate dictionary) cannot recognise a hostname or a serial by
        // shape under a near-miss key such as serialNumber or Hostname; only the exactly spelled keys mask by kind.
        PrivacyMaskingResponseBodyAdvice cold = new PrivacyMaskingResponseBodyAdvice(
                new SubnetPreservingIpMasker(KEY), new TopologyNamePseudonymizer(KEY));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("serialNumber", serial(42));
        body.put("Hostname", host(42));
        String text = json(cold.maskObject(body, null));
        assertThat(boundary.get(serial(42)).matcher(text).find()).isTrue();
        assertThat(boundary.get(host(42)).matcher(text).find()).isTrue();
        Map<String, Object> spelled = new LinkedHashMap<>();
        spelled.put("serial_number", serial(42));
        spelled.put("hostname", host(42));
        assertNoneOf(json(cold.maskObject(spelled, null)), serial(42), host(42));
    }

    @Test
    void OBSERVED_advisoryRowTextPassesOnlyWithAnAdvisoryId() {
        // Documented (ADVISORY_MATCHING_CONTRACT section 8): a version text reads as an address to the IP masker, so the
        // four advisory keys pass on a row that carries an advisory id and are masked as text everywhere else.
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("advisory_id", "vendor_x:abc-1");
        row.put("version", "9.18.4.50");
        row.put("title", "Synthetic advisory");
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(row, null);
        assertThat(out.get("version")).isEqualTo("9.18.4.50");
        Map<String, Object> other = new LinkedHashMap<>();
        other.put("version", "9.18.4.50");
        assertThat(((Map<?, ?>) advice.maskObject(other, null)).get("version")).isNotEqualTo("9.18.4.50");
    }

    @Test
    void OBSERVED_binaryAndPrimitiveArraysAreNotInspected() {
        // PO question: a byte[] (Jackson writes base64) or a primitive array holds no text the maskers could read; no
        // controller body carries one today, so the advice leaves them as they are.
        byte[] bytes = {1, 2, 3};
        int[] numbers = {4, 5};
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", bytes);
        body.put("rows", numbers);
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(out.get("items")).isSameAs(bytes);
        assertThat(out.get("rows")).isSameAs(numbers);
    }

    @Test
    void aMultiWordFieldNameIsNeverRenamedByARegisteredNameInsideIt() {
        // 2026-11-29: PacketAnalysisPayloadMaskingApiTest lost "fortinet_conversion" when one word of it was a registered name.
        pseudonymizer.maskDeviceName("fortinet", null);
        pseudonymizer.maskDeviceName("root", null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fortinet_conversion", 1);
        body.put("rootCause", 2);
        body.put("root_cause_text", 3);
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(new ArrayList<Object>(out.keySet())).isEqualTo(List.of("fortinet_conversion", "rootCause", "root_cause_text"));
    }

    @Test
    void OBSERVED_aLowerSnakeCaseKeyIsAFieldNameEvenWhenItIsARegisteredName() {
        // PO question: a key shaped like a multi-word field name (lower snake_case or lowerCamelCase) is never masked, so a map
        // keyed by such a name would show it; a hostname has no underscore (RFC 952/1123) and a single-word key is masked
        // when it equals a registered name, which is the cost of not hiding real fields such as "fortinet_conversion".
        pseudonymizer.maskDeviceName("core_edge_7", null);
        pseudonymizer.maskDeviceName("edgebox", null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("core_edge_7", 1);
        body.put("edgebox", 2);
        Map<?, ?> out = (Map<?, ?>) advice.maskObject(body, null);
        assertThat(out.containsKey("core_edge_7")).isTrue();
        assertThat(out.containsKey("edgebox")).isFalse();
    }
}
