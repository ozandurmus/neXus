package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;

/**
 * Sweep of backlog {@code aiview_masking_leak_audit} (AGENTS.md "Mandatory AIView inspection &amp; post-parsing
 * masking law"): manager-listed {@code grid_member} rows (V72) and the Infoblox {@code infoblox_grid_summary}
 * {@code top_networks} and {@code licenses[].member} (V92/V93) across the device, inventory and lifecycle routes.
 *
 * <p>The Symantec Management Center V271 {@code health_*} / {@code health_messages} view is swept by
 * {@code AiviewV271V273CatalogAndGridHealthSweepTest} and is deliberately not repeated here.</p>
 *
 * <p>Seeded into PostgreSQL 16 with per-run synthetic tags, RFC 5737 IPv4 addresses ({@code 192.0.2.x},
 * {@code 198.51.100.x}) and RFC 3849 IPv6 addresses ({@code 2001:db8:...}):
 * <ul>
 *   <li><b>Infoblox Grid Master</b> ({@code vendor_hint = 'infoblox'}, {@code role = 'management_server'}): two
 *       {@code grid_member} rows and one {@code infoblox_grid_summary} row carrying IPv4/IPv6 {@code top_networks}
 *       plus a dated, a permanent and a {@code "grid"}-scoped license.</li>
 *   <li><b>FortiManager</b> ({@code vendor_hint = 'fortinet'}, {@code role = 'management_server'}): two managed
 *       FortiGate {@code grid_member} rows.</li>
 * </ul>
 *
 * <p>Output prints only route, HTTP status, call label, and {@link ValueClass} counts -- never raw values.</p>
 */
class AiviewManagerGridAndHealthSweepTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final String TOP_NET_V4 = "198.51.100.64/26";
    private static final String TOP_NET_V4_BASE = "198.51.100.64";
    private static final String TOP_NET_V6 = "2001:db8:cafe::/48";
    private static final String TOP_NET_V6_PREFIX = "2001:db8:cafe";

    /** Planted raw value categories; the only thing about a value this test ever prints. */
    enum ValueClass {
        HOSTNAME, MANAGED_MEMBER_NAME, ADDRESS, SERIAL
    }

    /** Surviving raw values pinned by exact route and value class: empty (every planted identity is masked or redacted). */
    static final Map<String, Map<ValueClass, Integer>> KNOWN_LEAKS = Map.of();

    /** Seeded markers each route must expose across its calls so zero leak counts are proven over populated views. */
    static final Map<String, Set<String>> COVERAGE = Map.of(
            "GET /devices", Set.of("infoblox-device", "fmg-device"),
            "GET /devices/*", Set.of("infoblox-device", "fmg-device"),
            "GET /devices/*/inventory", Set.of("infoblox-device", "fmg-device", "grid-members", "grid-summary"),
            "GET /devices/*/lifecycle", Set.of("infoblox-device", "infoblox-licenses"),
            "GET /api/v2/lifecycle", Set.of("infoblox-device", "fmg-device", "infoblox-licenses"));

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static int port;
    private static Path work;
    private static Estate estate;

    private static final Map<String, ValueClass> rawValues = new LinkedHashMap<>();
    private static final Map<String, String> markers = new LinkedHashMap<>();

    // ------------------------------------------------------------------ boot

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("aiview_sweep_mgr_grid");
        work = Files.createTempDirectory("ui2-aiview-sweep-mgr-grid-");
        byte[] storeKey = new byte[32];
        RANDOM.nextBytes(storeKey);
        Path storeRoot = Files.createDirectory(work.resolve("artefacts"));
        var store = new FileArtefactStore(storeRoot,
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(storeKey)));
        estate = Estate.generate();
        seed(estate);
        context = new SpringApplicationBuilder(Ui2Application.class)
                .initializers(ctx -> ctx.addBeanFactoryPostProcessor(bf -> useTestArtefactStore(bf, store)))
                .run(
                        "--server.port=0",
                        "--spring.main.banner-mode=off",
                        "--ui2.db.url=" + fixture.databaseJdbcUrl(),
                        "--ui2.db.user-file=" + fixture.appUserSecretFile(),
                        "--ui2.db.password-file=" + fixture.appPasswordSecretFile(),
                        "--ui2.db.migrate-user-file=" + fixture.migrateUserSecretFile(),
                        "--ui2.db.migrate-password-file=" + fixture.migratePasswordSecretFile(),
                        "--ui2.role-binding.group-reference-key-file=" + keyFile("group_ref.key"),
                        "--ui2.credential-store.key-file=" + keyFile("credential.key"),
                        "--ui2.failover.master-key-file=" + work.resolve("failover.key"),
                        "--ui2.packet-analysis.root=" + Files.createDirectory(work.resolve("pa")),
                        "--ui2.sanitizer.work-dir=" + Files.createDirectory(work.resolve("sanitizer")),
                        "--ui2.scheduling.enabled=false");
        port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
    }

    private static void useTestArtefactStore(ConfigurableListableBeanFactory beanFactory,
            com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore store) {
        BeanDefinitionRegistry registry = (BeanDefinitionRegistry) beanFactory;
        registry.removeBeanDefinition("artefactStoreAccess");
        beanFactory.registerSingleton("artefactStoreAccess", new DeviceCompositionConfiguration.ArtefactStoreAccess(store));
        registry.removeBeanDefinition("machineConnector");
    }

    @AfterAll
    static void shutDown() throws IOException {
        if (context != null) context.close();
        if (fixture != null) fixture.close();
        if (work != null) {
            try (var paths = Files.walk(work)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private static Path keyFile(String name) throws IOException {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        Path file = work.resolve(name);
        Files.writeString(file, Base64.getEncoder().encodeToString(key));
        return file;
    }

    // ------------------------------------------------------------------ synthetic estate

    private static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    /** Lowercase-searchable synthetic token starting with a letter so it never collides with dictionary words. */
    private static String tag() {
        return "x" + hex(3);
    }

    record Device(String id, String vendor, String role, String transport, String model, String version,
            String hostname, String serial, String address) {
    }

    record ManagedMember(String hostName, String vipAddress) {
    }

    record Estate(
            Device infoblox,
            ManagedMember ibxMember1,
            ManagedMember ibxMember2,
            Device fortiManager,
            ManagedMember fmgMember1,
            ManagedMember fmgMember2) {

        static Estate generate() {
            int baseA = 20 + RANDOM.nextInt(100);
            int baseB = 130 + RANDOM.nextInt(100);

            Device infoblox = new Device(Ui2Rows.opaqueId("dev"), "infoblox", "management_server", "https",
                    "IB-V1516", "8.6.3", "ibx-gm-" + tag() + ".example.invalid",
                    "IB0" + hex(5).toUpperCase(Locale.ROOT), "192.0.2." + baseA);
            ManagedMember ibxMember1 = new ManagedMember("ibx-dns-" + tag() + ".example.invalid",
                    "192.0.2." + (baseA + 1));
            ManagedMember ibxMember2 = new ManagedMember("ibx-dhcp-" + tag() + ".example.invalid",
                    "192.0.2." + (baseA + 2));

            Device fortiManager = new Device(Ui2Rows.opaqueId("dev"), "fortinet", "management_server", "https",
                    "FortiManager-VM64", "7.4.3", "fmg-mgr-" + tag(),
                    "FM0" + hex(5).toUpperCase(Locale.ROOT), "198.51.100." + baseB);
            ManagedMember fmgMember1 = new ManagedMember("fgt-branch-" + tag(), "198.51.100." + (baseB + 1));
            ManagedMember fmgMember2 = new ManagedMember("fgt-edge-" + tag(), "198.51.100." + (baseB + 2));

            return new Estate(infoblox, ibxMember1, ibxMember2, fortiManager, fmgMember1, fmgMember2);
        }

        List<Device> devices() {
            return List.of(infoblox, fortiManager);
        }

        List<ManagedMember> managedMembers() {
            return List.of(ibxMember1, ibxMember2, fmgMember1, fmgMember2);
        }
    }

    // ------------------------------------------------------------------ seeding

    private static void seed(Estate e) throws Exception {
        rawValues.clear();
        markers.clear();

        for (Device d : e.devices()) {
            rawValues.put(d.hostname(), ValueClass.HOSTNAME);
            int dot = d.hostname().indexOf('.');
            if (dot >= 4) {
                rawValues.put(d.hostname().substring(0, dot), ValueClass.HOSTNAME);
            }
            rawValues.put(d.serial(), ValueClass.SERIAL);
            rawValues.put(d.address(), ValueClass.ADDRESS);
        }
        for (ManagedMember m : e.managedMembers()) {
            rawValues.put(m.hostName(), ValueClass.MANAGED_MEMBER_NAME);
            int dot = m.hostName().indexOf('.');
            if (dot >= 4) {
                rawValues.put(m.hostName().substring(0, dot), ValueClass.MANAGED_MEMBER_NAME);
            }
            rawValues.put(m.vipAddress(), ValueClass.ADDRESS);
        }
        rawValues.put(TOP_NET_V4, ValueClass.ADDRESS);
        rawValues.put(TOP_NET_V4_BASE, ValueClass.ADDRESS);
        rawValues.put(TOP_NET_V6, ValueClass.ADDRESS);
        rawValues.put(TOP_NET_V6_PREFIX, ValueClass.ADDRESS);

        markers.put(e.infoblox().id(), "infoblox-device");
        markers.put(e.fortiManager().id(), "fmg-device");

        try (Connection c = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(c);
            audited(c, Ui2Rows.ACTOR, () -> {
                for (Device d : e.devices()) {
                    exec(c, "insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, "
                            + "disabled, credential_reference_id, role, identity_mismatch_state, peer_follow_outcome, "
                            + "observed_hostname, observed_model, observed_software_version, recorded_identity_primary, "
                            + "recorded_identity_recorded_at, backup_target, discovery_match_key) "
                            + "values (?, ?, 'manual', true, 'ENROLLED', false, ?, ?, 'NONE', 'NONE', ?, ?, ?, ?, now(), true, ?)",
                            d.id(), d.vendor(), credential, d.role(), d.hostname(), d.model(), d.version(),
                            d.serial(), d.vendor() + "|" + d.serial());
                    exec(c, "insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values (?, ?, ?, ?)",
                            Ui2Rows.opaqueId("ep"), d.id(), d.transport(), d.address());
                    exec(c, "insert into device_platform_facts(device_id, serial_number, platform_family, source_read) "
                            + "values (?, ?, 'synthetic', 'synthetic_seed')", d.id(), d.serial());
                }

                // 1. Infoblox Grid Master inventory run + grid_member + infoblox_grid_summary
                String ibxRun = insertInventoryRun(c, e.infoblox().id(),
                        e.ibxMember1().hostName() + ", " + e.ibxMember2().hostName());
                exec(c, "insert into grid_member(member_id, run_id, host_name, vip_address, platform, hardware_type, "
                        + "hypervisor, grid_master, master_candidate, ha_enabled, ha_status, node_status, services) "
                        + "values (?, ?, ?, ?, 'VNIOS', 'IB-V1516', 'VMware', true, true, true, 'ACTIVE', 'WORKING', "
                        + "'DNS=WORKING,DHCP=WORKING')",
                        Ui2Rows.opaqueId("gm"), ibxRun, e.ibxMember1().hostName(), e.ibxMember1().vipAddress());
                exec(c, "insert into grid_member(member_id, run_id, host_name, vip_address, platform, hardware_type, "
                        + "hypervisor, grid_master, master_candidate, ha_enabled, ha_status, node_status, services) "
                        + "values (?, ?, ?, ?, 'VNIOS', 'IB-V2326', 'VMware', false, true, false, 'NOT_CONFIGURED', "
                        + "'WORKING', 'DNS=WORKING,NTP=WORKING')",
                        Ui2Rows.opaqueId("gm"), ibxRun, e.ibxMember2().hostName(), e.ibxMember2().vipAddress());

                String topNetworksJson = JSON.writeValueAsString(List.of(
                        Map.of("network", TOP_NET_V4, "percent", 81.2),
                        Map.of("network", TOP_NET_V6, "percent", 12.5)));
                String licensesJson = JSON.writeValueAsString(List.of(
                        Map.of("member", e.ibxMember1().hostName(), "expiry_date", "2027-06-01", "type", "DNS"),
                        Map.of("member", e.ibxMember1().hostName(), "expiration_status", "PERMANENT", "type", "GRID"),
                        Map.of("member", "grid", "expiry_date", "2027-06-01", "type", "NIOS")));
                exec(c, "insert into infoblox_grid_summary(run_id, dns_views, dns_views_at_least, auth_zones, "
                        + "auth_zones_at_least, dhcp_networks, dhcp_networks_at_least, dhcp_ranges, "
                        + "dhcp_ranges_at_least, top_networks, licenses) "
                        + "values (?, 2, false, 14, false, 8, false, 12, false, ?::jsonb, ?::jsonb)",
                        ibxRun, topNetworksJson, licensesJson);

                // 2. FortiManager inventory run + managed FortiGate grid_member rows
                String fmgRun = insertInventoryRun(c, e.fortiManager().id(),
                        e.fmgMember1().hostName() + ", " + e.fmgMember2().hostName());
                exec(c, "insert into grid_member(member_id, run_id, host_name, vip_address, platform, hardware_type, "
                        + "node_status, services) values (?, ?, ?, ?, 'FortiGate', 'FortiGate-600F', 'WORKING', '')",
                        Ui2Rows.opaqueId("gm"), fmgRun, e.fmgMember1().hostName(), e.fmgMember1().vipAddress());
                exec(c, "insert into grid_member(member_id, run_id, host_name, vip_address, platform, hardware_type, "
                        + "node_status, services) values (?, ?, ?, ?, 'FortiGate', 'FortiGate-200F', 'WARNING', '')",
                        Ui2Rows.opaqueId("gm"), fmgRun, e.fmgMember2().hostName(), e.fmgMember2().vipAddress());
            });
        }
    }

    private static String insertInventoryRun(Connection c, String deviceId, String virtualSystems) throws SQLException {
        String jobId = Ui2Rows.opaqueId("job");
        exec(c, "insert into jobs(job_id, job_type, target_kind, target_device_id, submitted_by_actor_fingerprint, "
                + "state, action_class, finished_at) values (?, 'https_inventory_collect', 'device', ?, ?, "
                + "'COMPLETED', 'read', now())",
                jobId, deviceId, Ui2Rows.ACTOR);
        String runId = Ui2Rows.opaqueId("inv");
        exec(c, "insert into device_inventory_run(run_id, device_id, job_id, collected_at, context_count, virtual_systems) "
                + "values (?, ?, ?, now(), 0, ?)",
                runId, deviceId, jobId, virtualSystems);
        return runId;
    }

    @FunctionalInterface
    private interface Work {
        void run() throws Exception;
    }

    private static void audited(Connection c, String actor, Work work) throws Exception {
        c.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(c, actor, Ui2Rows.ACTION);
            work.run();
            c.commit();
        } catch (Exception failure) {
            c.rollback();
            throw failure;
        } finally {
            c.setAutoCommit(true);
        }
    }

    private static void exec(Connection c, String sql, Object... args) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) st.setObject(i + 1, args[i]);
            st.executeUpdate();
        }
    }

    // ------------------------------------------------------------------ leak counting

    static List<Pattern> forms(String value, ValueClass cls) {
        List<Pattern> out = new ArrayList<>();
        if (cls == ValueClass.ADDRESS) {
            if (value.contains(":")) {
                out.add(Pattern.compile("(?<![0-9a-fA-F:])" + Pattern.quote(value) + "(?![0-9a-fA-F])",
                        Pattern.CASE_INSENSITIVE));
            } else if (value.contains("/")) {
                out.add(Pattern.compile("(?<![0-9.])" + Pattern.quote(value) + "(?![0-9])"));
            } else {
                out.add(Pattern.compile("(?<![0-9.])" + Pattern.quote(value) + "(?![0-9])"));
                out.add(Pattern.compile("(?<![0-9-])" + Pattern.quote(value.replace('.', '-')) + "(?![0-9])"));
            }
        } else {
            out.add(Pattern.compile(Pattern.quote(value), Pattern.CASE_INSENSITIVE));
        }
        return out;
    }

    static Map<ValueClass, Integer> count(String text, Map<String, ValueClass> raw) {
        Map<ValueClass, Integer> found = new TreeMap<>();
        for (var entry : raw.entrySet()) {
            int n = 0;
            for (Pattern p : forms(entry.getKey(), entry.getValue())) {
                Matcher m = p.matcher(text);
                while (m.find()) n++;
            }
            if (n > 0) found.merge(entry.getValue(), n, Integer::sum);
        }
        return found;
    }

    // ------------------------------------------------------------------ HTTP

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();

    private static final Duration REQUEST_TIMEOUT = requestTimeout(System.getenv("UI2_TEST_HTTP_TIMEOUT_S"));

    static Duration requestTimeout(String seconds) {
        if (seconds == null || seconds.isBlank()) return Duration.ofSeconds(30);
        int value = Integer.parseInt(seconds.strip());
        if (value < 30 || value > 600) throw new IllegalArgumentException("UI2_TEST_HTTP_TIMEOUT_S outside 30..600");
        return Duration.ofSeconds(value);
    }

    record Resp(int status, String body, Map<String, List<String>> headers) {
        String headerText() {
            StringBuilder sb = new StringBuilder();
            headers.forEach((name, values) -> {
                if ("set-cookie".equalsIgnoreCase(name)) return;
                for (String value : values) {
                    sb.append(name).append(": ").append(value).append('\n');
                }
            });
            return sb.toString();
        }

        String firstHeader(String name) {
            for (var entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name) && !entry.getValue().isEmpty()) {
                    return entry.getValue().get(0);
                }
            }
            return null;
        }
    }

    private static final Map<String, Integer> SENT = new TreeMap<>();

    private static Resp get(String target, String cookie) throws Exception {
        SENT.merge("GET", 1, Integer::sum);
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + target))
                .timeout(REQUEST_TIMEOUT).header("Accept", "application/json, text/plain, */*");
        if (cookie != null) request.header("Cookie", "ui2_session=" + cookie);
        HttpResponse<byte[]> response = HTTP.send(request.GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        return new Resp(response.statusCode(), new String(response.body(), StandardCharsets.UTF_8),
                response.headers().map());
    }

    private static String login() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(REQUEST_TIMEOUT).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JSON.writeValueAsString(Map.of("username", "aiview", "password", "aiview"))))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "aiview login");
        for (String cookie : response.headers().allValues("set-cookie")) {
            if (cookie.startsWith("ui2_session=")) {
                String value = cookie.substring("ui2_session=".length());
                int end = value.indexOf(';');
                return end < 0 ? value : value.substring(0, end);
            }
        }
        throw new IllegalStateException("no session cookie on the aiview login");
    }

    record Call(String key, String path, String detail) {
    }

    // ------------------------------------------------------------------ the sweep

    @Test
    void noPlantedRawValueSurvivesInManagerGridSummaryOrLifecycleViews() throws Exception {
        SENT.clear();
        String cookie = login();
        Estate e = estate;

        Map<String, Boolean> reachable = new TreeMap<>();
        for (var ep : AiviewReachableRoutes.all()) {
            if (ep.method().equals("GET") && COVERAGE.containsKey(ep.key())) {
                boolean may = ep.actionId() != null && AiviewReachableRoutes.aiviewMayCall(ep.actionId());
                reachable.merge(ep.key(), may, (a, b) -> a || b);
            }
        }
        for (String expectedReachable : COVERAGE.keySet()) {
            assertEquals(Boolean.TRUE, reachable.get(expectedReachable),
                    "static route audit says aiview can reach " + expectedReachable);
        }

        // Read the inventory views first on a cold process before GET /devices warms device-name caches.
        List<Call> calls = List.of(
                new Call("GET /devices/*/inventory", "/devices/" + e.infoblox().id() + "/inventory", "infoblox-inventory"),
                new Call("GET /devices/*/inventory", "/devices/" + e.fortiManager().id() + "/inventory", "fmg-inventory"),
                new Call("GET /devices", "/devices", "device-list"),
                new Call("GET /devices/*", "/devices/" + e.infoblox().id(), "infoblox-detail"),
                new Call("GET /devices/*", "/devices/" + e.fortiManager().id(), "fmg-detail"),
                new Call("GET /devices/*/lifecycle", "/devices/" + e.infoblox().id() + "/lifecycle", "infoblox-lifecycle"),
                new Call("GET /api/v2/lifecycle", "/api/v2/lifecycle", "fleet-lifecycle"));

        Map<String, Map<ValueClass, Integer>> leaks = new TreeMap<>();
        Map<String, Set<String>> seen = new TreeMap<>();
        Map<String, Integer> byKey = new TreeMap<>();
        List<String> report = new ArrayList<>();
        int[] total = {0};

        Map<String, Resp> responses = new LinkedHashMap<>();
        for (Call call : calls) {
            Resp resp = recordCall(call, cookie, leaks, seen, byKey, report, total);
            responses.put(call.detail(), resp);
        }

        // Structural & masking consistency checks on the populated responses.
        String maskedIbxPrimary = assertInfobloxInventory(responses.get("infoblox-inventory").body());
        assertFortiManagerInventory(responses.get("fmg-inventory").body());
        assertDevicesListMasksManagerVirtualSystems(responses.get("device-list").body(), e, maskedIbxPrimary);
        assertInfobloxDeviceLifecycle(responses.get("infoblox-lifecycle").body(), maskedIbxPrimary);
        assertFleetLifecycle(responses.get("fleet-lifecycle").body(), e.infoblox().id(), maskedIbxPrimary);

        report.forEach(System.out::println);
        System.out.println("AIVIEW_MANAGER_GRID_SUMMARY calls=" + calls.size() + " routes=" + byKey.size()
                + " planted_values=" + rawValues.size() + " surviving_raw_occurrences=" + total[0] + " sent=" + SENT);

        assertEquals(Map.of("GET", calls.size()), SENT, "only GET requests are sent after login");
        List<String> uncovered = new ArrayList<>();
        COVERAGE.forEach((route, expected) -> {
            if (!seen.getOrDefault(route, Set.of()).containsAll(expected)) {
                uncovered.add(route + " expected " + expected + " saw " + seen.get(route));
            }
        });
        assertEquals(List.of(), uncovered, "all seeded manager, grid-member, grid-summary and lifecycle markers must appear");
        assertEquals(KNOWN_LEAKS, leaks,
                "zero planted raw values may survive in any aiview response body or header");
    }

    private static Resp recordCall(Call call, String cookie, Map<String, Map<ValueClass, Integer>> leaks,
            Map<String, Set<String>> seen, Map<String, Integer> byKey, List<String> report, int[] total)
            throws Exception {
        Resp resp = get(call.path(), cookie);
        assertEquals(200, resp.status(), call.key() + " (" + call.detail() + ") HTTP status");
        assertEquals("true", resp.firstHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER),
                call.key() + " (" + call.detail() + ") sets X-Nexus-Masked header");
        assertFalse(resp.body().isBlank(), "response body is non-blank: " + call.key() + " (" + call.detail() + ")");

        Map<ValueClass, Integer> found = count(resp.body(), rawValues);
        Map<ValueClass, Integer> headerFound = count(resp.headerText(), rawValues);
        headerFound.forEach((cls, n) -> found.merge(cls, n, Integer::sum));

        if (!found.isEmpty()) {
            leaks.computeIfAbsent(call.key(), k -> new TreeMap<>());
            found.forEach((cls, n) -> leaks.get(call.key()).merge(cls, n, Integer::sum));
        }

        Set<String> kinds = seen.computeIfAbsent(call.key(), k -> new TreeSet<>());
        markers.forEach((marker, what) -> {
            if (resp.body().contains(marker)) kinds.add(what);
        });
        if (resp.body().contains("\"grid_members\":[{")) kinds.add("grid-members");
        if (resp.body().contains("\"top_networks\":[{")) kinds.add("grid-summary");
        if (resp.body().contains("\"license_status\":\"COLLECTED\"") && resp.body().contains("\"licenses\":[{")) {
            kinds.add("infoblox-licenses");
        }

        int sum = found.values().stream().mapToInt(Integer::intValue).sum();
        total[0] += sum;
        byKey.merge(call.key(), 1, Integer::sum);
        report.add(String.format(Locale.ROOT, "AIVIEW_MGR_GRID %3d %-30s %-20s raw=%s",
                resp.status(), call.key(), call.detail(), found.isEmpty() ? "0" : found.toString()));
        return resp;
    }

    private static String assertInfobloxInventory(String body) throws Exception {
        JsonNode root = JSON.readTree(body);
        JsonNode members = root.path("grid_members");
        assertTrue(members.isArray() && members.size() == 2, "Infoblox inventory exposes both grid members");
        String maskedPrimary = null;
        for (JsonNode member : members) {
            String vs = member.path("virtual_system").asText("");
            String addr = member.path("address").asText("");
            assertTrue(vs.startsWith("MD-"), "Infoblox grid member virtual_system masked to MD-*");
            assertFalse(addr.isBlank(), "Infoblox grid member address present and masked");
            assertTrue(member.path("services").isArray() && !member.path("services").isEmpty(),
                    "Infoblox grid member services preserved");
            if (member.path("grid_master").asBoolean(false)) {
                maskedPrimary = vs;
            }
        }
        assertNotNull(maskedPrimary, "Infoblox primary grid master row present");

        JsonNode summary = root.path("grid_summary");
        assertTrue(summary.isObject(), "Infoblox grid_summary present");
        JsonNode topNetworks = summary.path("top_networks");
        assertEquals(2, topNetworks.size(), "Infoblox grid_summary.top_networks has both seeded networks");
        String maskedV4Net = topNetworks.get(0).path("network").asText("");
        String maskedV6Net = topNetworks.get(1).path("network").asText("");
        assertTrue(maskedV4Net.endsWith("/26") && !TOP_NET_V4.equals(maskedV4Net),
                "IPv4 top_network masked preserving /26 prefix");
        assertEquals("[REDACTED_IP]", maskedV6Net, "IPv6 top_network redacted fail-closed");

        JsonNode licenses = summary.path("licenses");
        assertEquals(3, licenses.size(), "Infoblox grid_summary.licenses has dated, permanent, and grid rows");
        Map<String, String> memberByType = new LinkedHashMap<>();
        for (JsonNode lic : licenses) {
            memberByType.put(lic.path("type").asText(), lic.path("member").asText());
        }
        assertEquals(maskedPrimary, memberByType.get("DNS"),
                "dated license member uses the exact MD-* pseudonym of grid_members[].virtual_system");
        assertEquals(maskedPrimary, memberByType.get("GRID"),
                "permanent license member uses the exact MD-* pseudonym of grid_members[].virtual_system");
        assertEquals("grid", memberByType.get("NIOS"),
                "grid-wide license member stays literal 'grid'");
        return maskedPrimary;
    }

    private static void assertFortiManagerInventory(String body) throws Exception {
        JsonNode root = JSON.readTree(body);
        JsonNode members = root.path("grid_members");
        assertTrue(members.isArray() && members.size() == 2, "FortiManager inventory exposes both managed FortiGates");
        for (JsonNode member : members) {
            assertTrue(member.path("virtual_system").asText("").startsWith("MD-"),
                    "FortiManager managed FortiGate masked to MD-*");
            assertFalse(member.path("address").asText("").isBlank(), "FortiManager managed FortiGate address masked");
            assertEquals("FortiGate", member.path("platform").asText(""), "FortiGate platform product fact preserved");
            assertTrue(member.path("health_state").isNull(), "FortiManager leaves V271 health_state null");
        }
        assertTrue(root.path("grid_summary").isNull(),
                "FortiManager has no infoblox_grid_summary");
    }

    private static void assertDevicesListMasksManagerVirtualSystems(String body, Estate e, String maskedIbxPrimary)
            throws Exception {
        JsonNode devices = JSON.readTree(body).path("devices");
        assertTrue(devices.isArray(), "GET /devices returns devices array");
        Set<String> managerIds = Set.of(e.infoblox().id(), e.fortiManager().id());
        int seenManagers = 0;
        for (JsonNode dev : devices) {
            String id = dev.path("device_id").asText();
            if (!managerIds.contains(id)) continue;
            seenManagers++;
            String vs = dev.path("virtual_systems").asText("");
            assertFalse(vs.isBlank(), "manager virtual_systems populated on GET /devices");
            String[] parts = vs.split(",\\s*");
            assertEquals(2, parts.length, "manager virtual_systems lists both managed members");
            for (String part : parts) {
                assertTrue(part.startsWith("MD-"), "manager virtual_systems entry masked to MD-* on GET /devices");
            }
            if (e.infoblox().id().equals(id)) {
                assertTrue(Set.of(parts).contains(maskedIbxPrimary),
                        "Infoblox GET /devices virtual_systems matches grid_members[].virtual_system");
            }
        }
        assertEquals(2, seenManagers, "both manager devices present in GET /devices");
    }

    private static void assertInfobloxDeviceLifecycle(String body, String maskedIbxPrimary) throws Exception {
        JsonNode row = JSON.readTree(body);
        assertEquals("COLLECTED", row.path("license_status").asText(), "Infoblox device lifecycle license_status");
        assertMaskedInfobloxLifecycleLicenses(row.path("licenses"), maskedIbxPrimary, "GET /devices/{id}/lifecycle");
    }

    private static void assertFleetLifecycle(String body, String infobloxId, String maskedIbxPrimary) throws Exception {
        JsonNode devices = JSON.readTree(body).path("devices");
        assertTrue(devices.isArray(), "GET /api/v2/lifecycle returns devices array");
        JsonNode infobloxRow = null;
        for (JsonNode row : devices) {
            if (infobloxId.equals(row.path("device_id").asText())) {
                infobloxRow = row;
                break;
            }
        }
        assertNotNull(infobloxRow, "Infoblox device present in GET /api/v2/lifecycle");
        assertEquals("COLLECTED", infobloxRow.path("license_status").asText(), "Infoblox fleet lifecycle license_status");
        assertMaskedInfobloxLifecycleLicenses(infobloxRow.path("licenses"), maskedIbxPrimary, "GET /api/v2/lifecycle");
    }

    private static void assertMaskedInfobloxLifecycleLicenses(JsonNode licenses, String maskedIbxPrimary, String label) {
        assertTrue(licenses.isArray() && licenses.size() == 3, label + " exposes all 3 Infoblox license rows");
        Map<String, String> memberByName = new LinkedHashMap<>();
        for (JsonNode lic : licenses) {
            memberByName.put(lic.path("name").asText(), lic.path("member").asText());
        }
        assertEquals(maskedIbxPrimary, memberByName.get("DNS"),
                label + " dated DNS license member matches MD-* pseudonym");
        assertEquals(maskedIbxPrimary, memberByName.get("GRID"),
                label + " permanent GRID license member matches MD-* pseudonym");
        assertEquals("grid", memberByName.get("NIOS"),
                label + " grid-wide NIOS license member stays literal 'grid'");
        assertNotEquals("grid", maskedIbxPrimary);
    }

    @Test
    void counterMatchesIpv4Ipv6CidrsNamesAndSerialsWithoutFalsePositives() {
        Map<String, ValueClass> raw = Map.of(
                "198.51.100.64", ValueClass.ADDRESS,
                "2001:db8:cafe", ValueClass.ADDRESS,
                "ibx-dns-xa1b2c.example.invalid", ValueClass.MANAGED_MEMBER_NAME,
                "IB0123456789", ValueClass.SERIAL);
        assertEquals(Map.of(
                ValueClass.ADDRESS, 3,
                ValueClass.MANAGED_MEMBER_NAME, 1,
                ValueClass.SERIAL, 1),
                count("[\"198.51.100.64/26\",\"198-51-100-64\",\"198.51.100.640\",\"2001:DB8:CAFE::/48\","
                        + "\"IBX-DNS-XA1B2C.EXAMPLE.INVALID\",\"ib0123456789\"]", raw));
        assertEquals(Map.of(),
                count("{\"virtual_system\":\"MD-TANGO-04\",\"network\":\"240.18.44.64/26\",\"ipv6\":\"[REDACTED_IP]\","
                        + "\"member\":\"grid\",\"serial\":\"SN-0123456789\"}", raw));
    }
}
