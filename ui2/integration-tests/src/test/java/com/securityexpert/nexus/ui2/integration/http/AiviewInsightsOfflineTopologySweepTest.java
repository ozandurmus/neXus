package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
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
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;

/**
 * Sweep round 8 of backlog {@code aiview_masking_leak_audit} (AGENTS.md "Mandatory AIView inspection &amp;
 * post-parsing masking law"): six planes that rounds 1-7 never seeded. A synthetic estate with planted raw values is
 * written into a real PostgreSQL 16 database, the application is booted, the {@code aiview} persona
 * ({@code role:replay_viewer}) logs in, GETs each route below, and every planted raw value is counted in every body.
 * Output names route, status and value <em>class</em> with a count, never a value.
 *
 * <table>
 *   <caption>Route coverage</caption>
 *   <tr><th>Route</th><th>Plane</th><th>Status</th></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/insights</td><td>Policy Insights overview and list</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/insight?insightId=</td><td>Policy Insights detail</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/proposal</td><td>Policy Insights reorder-only proposal</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/offline-analyses</td><td>Offline analyses of a policy</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/policy/offline-analyses/{id}</td><td>One offline analysis (rule and object usage)</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/path-analysis/validate/{validationId}</td><td>Path validation run and hops</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/topology/overrides</td><td>Topology manual overrides</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/system-logs/{deviceId}/sources</td><td>System-log source ledger</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/system-logs/{deviceId}/hcp</td><td>Check Point health-check report files</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/system-logs/{deviceId}/spike-data</td><td>Spike data directories</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/sanitize/jobs</td><td>Data Sanitizer capabilities (every permission false)</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/sanitize/jobs/{jobId}</td><td>Sanitizer job</td><td>NOT COVERED (refused by design)</td></tr>
 *   <tr><td>GET /api/v2/sanitize/jobs/{jobId}/download</td><td>Sanitizer output</td><td>NOT COVERED (refused by design)</td></tr>
 *   <tr><td>GET /api/v2/sanitize/reverts/{revertId}</td><td>Sanitizer revert job</td><td>NOT COVERED (refused by design)</td></tr>
 * </table>
 *
 * <p>The three refused sanitizer routes are asserted as 403 whose body carries no planted value; they are never listed
 * as covered, because aiview sees no payload there.</p>
 *
 * <p>Seeded planes: a Check Point package (shadowed, conflicting and unused rules, duplicate address objects, a raw
 * layer, section, package and domain name, the administrator as last modifier); one stored offline analysis in the
 * aggregate shape the service reads (rule and object names, observed addresses, uploader, a file name that names a
 * host); one path validation with MATCH, MISMATCH, NOT_EVALUABLE and a still-pending hop whose stored plan names zones,
 * a virtual router, a rule and addresses (never returned); two topology overrides (one revoked) with raw contexts,
 * interface names, a subnet, a note and an author; a source cursor and runs, an HCP file and Spike directories (name
 * classes and member classes deliberately carry a host name the schema would accept); a sanitizer job and revert job
 * created by the administrator.</p>
 *
 * <p>The class is self-contained on purpose (other sweeps are edited by other lanes): the boot, login, row-insert and
 * body-scan helpers are copies of the neighbouring sweeps'.</p>
 */
class AiviewInsightsOfflineTopologySweepTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What a planted value is; the only thing about a value this test ever prints. */
    enum ValueClass {
        HOSTNAME, ADDRESS, SERIAL, PRINCIPAL, RULE_NAME, OBJECT_NAME, POLICY_NAME, LAYER_OR_DOMAIN_NAME, CONTEXT_OR_INTERFACE,
        FILE_OR_DIRECTORY_NAME
    }

    private static final String INSIGHTS = "GET /api/v2/policy/policies/{id}/insights";
    private static final String INSIGHT = "GET /api/v2/policy/policies/{id}/insight";
    private static final String PROPOSAL = "GET /api/v2/policy/policies/{id}/proposal";
    private static final String PROPOSAL_PREVIEW = "POST /api/v2/policy/policies/{id}/proposals/preview";
    private static final String OFFLINE_LIST = "GET /api/v2/policy/policies/{id}/offline-analyses";
    private static final String OFFLINE_ONE = "GET /api/v2/policy/offline-analyses/{id}";
    private static final String VALIDATION = "GET /api/v2/path-analysis/validate/{validationId}";
    private static final String OVERRIDES = "GET /api/v2/topology/overrides";
    private static final String SOURCES = "GET /api/v2/system-logs/{deviceId}/sources";
    private static final String HCP = "GET /api/v2/system-logs/{deviceId}/hcp";
    private static final String SPIKE = "GET /api/v2/system-logs/{deviceId}/spike-data";
    private static final String SANITIZE_JOBS = "GET /api/v2/sanitize/jobs";
    private static final String SANITIZE_JOB = "GET /api/v2/sanitize/jobs/{jobId}";
    private static final String SANITIZE_DOWNLOAD = "GET /api/v2/sanitize/jobs/{jobId}/download";
    private static final String SANITIZE_REVERT = "GET /api/v2/sanitize/reverts/{revertId}";

    /** The same route for the seeded Palo Alto package (a second response key, not a second route). */
    private static final String PROPOSAL_PAN = PROPOSAL + " [Palo Alto package]";
    private static final String INSIGHTS_PAN = INSIGHTS + " [Palo Alto package]";
    private static final String INSIGHT_CP_I8 = INSIGHT + " [Check Point I8]";
    private static final String INSIGHT_CP_I9 = INSIGHT + " [Check Point I9]";
    private static final String INSIGHT_PAN_I8 = INSIGHT + " [Palo Alto I8]";
    private static final String PROPOSAL_PREVIEW_PAN = PROPOSAL_PREVIEW + " [Palo Alto package]";

    private static final List<String> COVERED = List.of(INSIGHTS, INSIGHT, PROPOSAL, OFFLINE_LIST, OFFLINE_ONE, VALIDATION, OVERRIDES,
            SOURCES, HCP, SPIKE, SANITIZE_JOBS);
    private static final List<String> REFUSED = List.of(SANITIZE_JOB, SANITIZE_DOWNLOAD, SANITIZE_REVERT);

    /**
     * Surviving raw values per route and value class, found by this sweep. Empty: the one finding of this round
     * ({@code GET /api/v2/topology/overrides}, the bare {@code context} of each override end) is closed by the
     * shape-keyed {@code context} case of {@code PrivacyMaskingResponseBodyAdvice}. A new leak, or a larger count, fails
     * the test.
     *
     * <p>Note: {@code GET /api/v2/system-logs/{deviceId}/spike-data} previously leaked embedded host names in
     * {@code directories[].name_class} and {@code directories[].member_classes[].class} (2 + 2), which is now closed
     * by {@code TopologyNamePseudonymizer.knownNamesPattern()} matching across {@code -} delimiters (sweep round 6 fix);
     * spike-data now returns 0 surviving planted raw values.</p>
     */
    static final Map<String, Map<ValueClass, Integer>> KNOWN_LEAKS = Map.of();

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static int port;
    private static Path work;
    private static Estate estate;
    /** The encrypted store the HCP archive of the system-log seed is written to (the same store the service reads). */
    private static com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore archiveStore;

    // ------------------------------------------------------------------ boot (copied from the neighbouring sweeps)

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("aiview_insights_offline");
        work = Files.createTempDirectory("ui2-aiview-insights-offline-");
        byte[] storeKey = new byte[32];
        RANDOM.nextBytes(storeKey);
        Path storeRoot = Files.createDirectory(work.resolve("artefacts"));
        var store = new FileArtefactStore(storeRoot,
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(storeKey)));
        archiveStore = store;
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
                        "--ui2.policy-insights.counter-samples.enabled=true",
                        "--ui2.scheduling.enabled=false");
        port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
    }

    /** The env-configured (here: absent) artefact store is replaced, and the fixed machine port is not opened. */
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
                paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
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

    // ------------------------------------------------------------------ the synthetic estate

    private static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    private static String sha256Hex(String text) throws Exception {
        return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    /** A token with at least one letter, so it can never equal a digits-only pseudonym suffix. */
    private static String tag() {
        return "x" + hex(3);
    }

    record Device(String id, String vendor, String role, String hostname, String serial, String address, String cluster) {
    }

    /** Every planted raw value, generated per run. */
    record Estate(Device cpA, Device cpB, Device pan, Device mgmt, String principal, String v6, String transit,
            String policyName, String policyId, String domainId, String domainName, String packageLayer, String sectionName,
            String objectAName, String objectBName, String objectNetName, String objectWideName,
            String objectAddress, String netAddress, String wideAddress,
            String ruleOne, String ruleTwo, String ruleThree, String ruleFour, String ruleFive, String zoneA, String zoneB,
            String virtualRouter, String ifaceA, String ifaceB, String contextA, String contextB, String subnet,
            String uploadName, String spikeDirectory, String note, PanPackage panPackage, Map<String, ValueClass> raw) {

        static Estate generate() {
            String cluster = "CLX-ROMEO-" + tag().toUpperCase(Locale.ROOT);
            int base = 20 + RANDOM.nextInt(150);
            Device a = new Device(Ui2Rows.opaqueId("dev"), "check_point", "gateway",
                    "FW-TANGO-" + tag().toUpperCase(Locale.ROOT), "CP" + hex(5).toUpperCase(Locale.ROOT), "192.0.2." + base, cluster);
            Device b = new Device(Ui2Rows.opaqueId("dev"), "check_point", "gateway", "ist" + tag() + "-fw-02",
                    "CP" + hex(5).toUpperCase(Locale.ROOT), "192.0.2." + (base + 1), cluster);
            Device pan = new Device(Ui2Rows.opaqueId("dev"), "palo_alto", "gateway", "dc" + tag() + "-edge-gw01",
                    "0" + hex(6).replaceAll("[a-f]", "7"), "192.0.2." + (base + 2), null);
            Device mgmt = new Device(Ui2Rows.opaqueId("dev"), "check_point", "management_server", "core" + tag() + "-smc-a",
                    "CP" + hex(5).toUpperCase(Locale.ROOT), "192.0.2." + (base + 3), null);
            String principal = "adm" + tag() + ".ops";
            int net = base % 150 + 1;
            String v6 = "2001:db8:" + hex(2) + "::" + (1 + RANDOM.nextInt(200));
            String transit = "198.51.100." + (net + 2);
            int blockBase = ((net + 8) / 8) * 8;
            String objectAddress = "198.51.100." + net;
            String wideAddress = "203.0.113." + blockBase;
            String netAddress = "203.0.113." + (blockBase + 3);
            String policyName = "pkg-" + tag() + "-branches";
            String domainName = "dom-" + tag() + "-retail";
            String layer = "lyr-" + tag() + "-access";
            String section = "sec-" + tag() + "-inbound";
            String objectA = "h-" + tag() + "-dbsrv";
            String objectB = "h-" + tag() + "-dbsrv-copy";
            String objectNet = "n-" + tag() + "-cardnet";
            String objectWide = "n-" + tag() + "-cardsupernet";
            String r1 = "allow-" + tag() + "-payroll";
            String r2 = "again-" + tag() + "-payroll";
            String r3 = "deny-" + tag() + "-legacy";
            String r4 = "idle-" + tag() + "-vendor";
            String r5 = "promote-" + tag() + "-vendorsubnet";
            String zoneA = "zn-" + tag() + "-cardholder";
            String zoneB = "zn-" + tag() + "-corebank";
            String vr = "vr-" + tag() + "-wan";
            String ifaceA = "bond" + tag() + ".410";
            String ifaceB = "ethernet1/" + tag();
            String contextA = "vs-" + tag() + "-dmz";
            String contextB = "vsys-" + tag();
            String subnet = "198.51.100." + (net + 40) + "/29";
            PanPackage panPackage = PanPackage.generate(net);
            String upload = "traffic-" + a.hostname() + "-export.csv";
            String spike = "spike-" + b.hostname();
            String note = "cabling checked by " + principal + " between " + a.hostname() + " and " + pan.hostname() + " ("
                    + transit + ", " + a.serial() + ")";
            Map<String, ValueClass> raw = new LinkedHashMap<>();
            for (Device d : List.of(a, b, pan, mgmt)) {
                raw.put(d.hostname(), ValueClass.HOSTNAME);
                raw.put(d.serial(), ValueClass.SERIAL);
                raw.put(d.address(), ValueClass.ADDRESS);
            }
            raw.put(cluster, ValueClass.HOSTNAME);
            raw.put(v6, ValueClass.ADDRESS);
            raw.put(transit, ValueClass.ADDRESS);
            raw.put(objectAddress, ValueClass.ADDRESS);
            raw.put(netAddress, ValueClass.ADDRESS);
            raw.put(wideAddress, ValueClass.ADDRESS);
            raw.put(principal, ValueClass.PRINCIPAL);
            raw.put(policyName, ValueClass.POLICY_NAME);
            raw.put(domainName, ValueClass.LAYER_OR_DOMAIN_NAME);
            raw.put(layer, ValueClass.LAYER_OR_DOMAIN_NAME);
            raw.put(section, ValueClass.LAYER_OR_DOMAIN_NAME);
            raw.put(objectA, ValueClass.OBJECT_NAME);
            raw.put(objectB, ValueClass.OBJECT_NAME);
            raw.put(objectNet, ValueClass.OBJECT_NAME);
            raw.put(objectWide, ValueClass.OBJECT_NAME);
            for (String rule : List.of(r1, r2, r3, r4, r5)) raw.put(rule, ValueClass.RULE_NAME);
            for (String name : List.of(zoneA, zoneB, vr, ifaceA, ifaceB, contextA, contextB)) {
                raw.put(name, ValueClass.CONTEXT_OR_INTERFACE);
            }
            raw.put(upload, ValueClass.FILE_OR_DIRECTORY_NAME);
            raw.put(spike, ValueClass.FILE_OR_DIRECTORY_NAME);
            raw.put(panPackage.policyName(), ValueClass.POLICY_NAME);
            raw.put(panPackage.deviceGroup(), ValueClass.LAYER_OR_DOMAIN_NAME);
            raw.put(panPackage.parentGroup(), ValueClass.LAYER_OR_DOMAIN_NAME);
            raw.put(panPackage.zoneUntrust(), ValueClass.CONTEXT_OR_INTERFACE);
            raw.put(panPackage.profileGroup(), ValueClass.OBJECT_NAME);
            raw.put(panPackage.logSetting(), ValueClass.OBJECT_NAME);
            raw.put(panPackage.objectLoName(), ValueClass.OBJECT_NAME);
            raw.put(panPackage.objectNetName(), ValueClass.OBJECT_NAME);
            raw.put(panPackage.addressLo(), ValueClass.ADDRESS);
            raw.put(panPackage.addressNet(), ValueClass.ADDRESS);
            for (String rule : List.of(panPackage.ruleBroad(), panPackage.ruleDeny(), panPackage.ruleSpecific(), panPackage.rulePost())) {
                raw.put(rule, ValueClass.RULE_NAME);
            }
            return new Estate(a, b, pan, mgmt, principal, v6, transit, policyName, "policy-" + UUID.randomUUID(),
                    "domain-" + UUID.randomUUID(), domainName, layer, section, objectA, objectB, objectNet, objectWide,
                    objectAddress, netAddress, wideAddress, r1, r2, r3, r4, r5, zoneA, zoneB, vr, ifaceA, ifaceB,
                    contextA, contextB, subnet, upload, spike, note, panPackage, Map.copyOf(raw));
        }

        List<Device> devices() {
            return List.of(cpA, cpB, pan, mgmt);
        }
    }

    /**
     * Planted raw values of the seeded Palo Alto package: device-group names (the section source), an untrust zone
     * beside the estate's two zones, rule, address-object, profile-group and log-forwarding names, and the addresses.
     */
    record PanPackage(String policyId, String policyName, String deviceGroup, String parentGroup, String zoneUntrust,
            String ruleBroad, String ruleDeny, String ruleSpecific, String rulePost, String objectLoName, String objectNetName,
            String addressLo, String addressNet, String profileGroup, String logSetting) {

        static PanPackage generate(int net) {
            // A /29 block clear of the estate's other 198.51.100.x values (net, net + 2, net + 40/29).
            int block = ((net + 48) / 8) * 8;
            return new PanPackage("policy-" + UUID.randomUUID(), "pol-" + tag() + "-edge", "dg-" + tag() + "-cardholder",
                    "dg-" + tag() + "-emea", "zn-" + tag() + "-untrust", "allow-" + tag() + "-branchnet",
                    "deny-" + tag() + "-lateral", "allow-" + tag() + "-posnet", "allow-" + tag() + "-postrule",
                    "h-" + tag() + "-poslane", "n-" + tag() + "-posnet", "198.51.100." + (block + 1),
                    "198.51.100." + block, "prof-" + tag() + "-strict", "logfwd-" + tag() + "-siem");
        }
    }

    // ------------------------------------------------------------------ seeding

    /** Opaque identifiers the routes are addressed by. */
    private static final Map<String, String> ids = new TreeMap<>();

    private static void seed(Estate e) throws Exception {
        try (Connection c = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(c);
            audited(c, e.principal(), Ui2Rows.ACTION, () -> {
                for (Device d : e.devices()) {
                    exec(c, "insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, "
                            + "disabled, credential_reference_id, role, identity_mismatch_state, peer_follow_outcome, "
                            + "observed_hostname, observed_model, observed_software_version, observed_ha_role, "
                            + "recorded_identity_primary, recorded_identity_recorded_at, cluster_member_ref, backup_target, "
                            + "discovery_match_key) values (?, ?, 'manual', true, 'ENROLLED', false, ?, ?, 'NONE', ?, ?, "
                            + "'synthetic-model', 'R81.20', ?, ?, now(), ?, true, ?)",
                            d.id(), d.vendor(), credential, d.role(), d.cluster() == null ? "NONE" : "CORROBORATED",
                            d.hostname(), d.cluster() == null ? null : "active", d.serial(), d.cluster(),
                            d.vendor() + "|" + d.serial());
                    exec(c, "insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values (?, ?, 'ssh_exec', ?)",
                            Ui2Rows.opaqueId("ep"), d.id(), d.address());
                    exec(c, "insert into device_platform_facts(device_id, serial_number, platform_family, source_read) "
                            + "values (?, ?, 'synthetic', 'synthetic_seed')", d.id(), d.serial());
                }
                // The management server's second endpoint is IPv6.
                exec(c, "insert into endpoints(endpoint_id, device_id, transport_kind, address_ref, created_at) "
                        + "values (?, ?, 'https', ?, now() + interval '1 second')", Ui2Rows.opaqueId("ep"), e.mgmt().id(), e.v6());
            });
            seedPolicy(c, e);
            seedPanPolicy(c, e);
            seedOfflineAnalysis(c, e);
            seedPathValidation(c, e);
            seedTopologyOverrides(c, e);
            seedSystemLogs(c, e);
            seedSanitizer(c, e);
        }
    }

    private static PolicySnapshot.PolicyObject address(String id, String name, String value) {
        return new PolicySnapshot.PolicyObject(id, name, "address", List.of(), List.of("ipv4-address: " + value), "RESOLVED");
    }

    private static PolicySnapshot.Cell cell(String id) {
        return new PolicySnapshot.Cell(List.of(id), false);
    }

    /**
     * A Check Point package of the management server: r1 and r2 are the same match (r2 is fully shadowed), r3 matches the
     * same values on a differently named object with the opposite action, r4 has a stored zero hit count. The layer,
     * section, package and domain names, the object names and the administrator as last modifier are raw.
     */
    private static void seedPolicy(Connection c, Estate e) throws Exception {
        String objectA = "obj-" + UUID.randomUUID();
        String objectB = "obj-" + UUID.randomUUID();
        String objectNet = "obj-" + UUID.randomUUID();
        String objectWide = "obj-" + UUID.randomUUID();
        String timeExpired = "obj-" + UUID.randomUUID();
        String objectNonOverlap = "obj-" + UUID.randomUUID();
        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicySnapshot.PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put(objectA, address(objectA, e.objectAName(), e.objectAddress()));
        objects.put(objectB, address(objectB, e.objectBName(), e.objectAddress()));
        objects.put(objectNet, new PolicySnapshot.PolicyObject(objectNet, e.objectNetName(), "address", List.of(),
                List.of("ip-netmask: " + e.netAddress() + "/32"), "RESOLVED"));
        objects.put(objectWide, new PolicySnapshot.PolicyObject(objectWide, e.objectWideName(), "address", List.of(),
                List.of("ip-netmask: " + e.wideAddress() + "/29"), "RESOLVED"));
        objects.put(objectNonOverlap, new PolicySnapshot.PolicyObject(objectNonOverlap, e.objectAName() + "-sched", "address", List.of(),
                List.of("ipv4-address: " + e.transit()), "RESOLVED"));
        objects.put(timeExpired, new PolicySnapshot.PolicyObject(timeExpired, "sched-" + e.policyName(), "time", List.of(), List.of(), "RESOLVED",
                new com.securityexpert.nexus.ui2.policy.PolicySchedule("one-time", null, "2026-01-15T00:00", List.of(), "UTC", true)));
        Map<String, List<String>> extras = Map.of("time", List.of("any"), "install-on", List.of("any"),
                "layer-name", List.of(e.packageLayer()), "last-modifier", List.of(e.principal()));
        Map<String, List<String>> expiredExtras = Map.of("time", List.of(timeExpired), "install-on", List.of("any"),
                "layer-name", List.of(e.packageLayer()), "last-modifier", List.of(e.principal()));
        String comment = "requested by " + e.principal() + " for " + e.cpA().hostname() + " (" + e.v6() + ")";
        var r1 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 1, e.ruleOne(), true,
                cell(objectA), cell("any"), cell("any"), cell("any"), "Accept", "Log", comment, extras);
        var r2 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 2, e.ruleTwo(), true,
                cell(objectA), cell("any"), cell("any"), cell("any"), "Accept", "Log", "duplicate of " + e.ruleOne(), extras);
        var r3 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 3, e.ruleThree(), true,
                cell(objectB), cell("any"), cell("any"), cell("any"), "Drop", "Log", "", extras);
        var r4 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 4, e.ruleFour(), true,
                cell(objectNet), cell("any"), cell("any"), cell("any"), "Accept", "Log", "vendor access from " + e.transit(), extras)
                .withHitCounts(new PolicySnapshot.HitCounts(0L, null, null, "mds", Instant.now().toString(), "zero", List.of()));
        // r5 (/29) partly overlaps earlier r4 (/32 inside the /29) with the same Accept/Log signature and no rule between:
        // yields an accepted SAFE move in GET /api/v2/policy/policies/{id}/proposal.
        var r5 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 5, e.ruleFive(), true,
                cell(objectWide), cell("any"), cell("any"), cell("any"), "Accept", "Log", "subnet of " + e.objectWideName(), extras);
        // r6 (disabled at first collection, vendor-stamped with planted principal) and r7 (expired schedule) exercise Lane R-1 I8 & I9 metadata.
        var r6 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 6, e.ruleThree() + "-off", false,
                cell(objectNonOverlap), cell("any"), cell("any"), cell("any"), "Drop", "Log", comment, extras);
        var r7 = new PolicySnapshot.Rule("rule-" + UUID.randomUUID(), UUID.randomUUID().toString(), 7, e.ruleFour() + "-exp", true,
                cell(objectNonOverlap), cell("any"), cell("any"), cell("any"), "Accept", "Log", comment, expiredExtras);
        var metadata = new PolicySnapshot.Metadata(e.policyId(), e.mgmt().id(), e.mgmt().hostname(), "CP", e.domainId(),
                e.domainName(), e.policyName(), Instant.now().toString(), null,
                List.of(new PolicySnapshot.Target(e.cpA().id(), e.cpA().hostname(), "", "IN_SYNC"),
                        new PolicySnapshot.Target(e.cpB().id(), e.cpB().hostname(), "", "IN_SYNC")));
        var snapshot = new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", e.sectionName(), "CP access layer", null, List.of(r1, r2, r3, r4, r5, r6, r7))),
                objects);
        audited(c, e.principal(), Ui2Rows.ACTION, () -> exec(c,
                "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, now(), ?::jsonb, ?::jsonb)",
                e.policyId(), JSON.writeValueAsString(metadata), JSON.writeValueAsString(snapshot)));
        ids.put("ruleOneId", r1.id());
        ids.put("ruleOneUuid", r1.uuid());
        ids.put("objectAId", objectA);
        seedCounterSamples(c, e, List.of(r1, r2, r3, r4, r5, r6, r7));
    }

    /**
     * Policy Insights S7 (counter samples contract CS-14): three SAMPLED collections six hours apart (the newest six hours ago) and one NOT_SAMPLED
     * collection, with one Check Point sample of every rule of the package in each SAMPLED one. The rows are keyed by the digest of the history rule
     * key, exactly as the V406 trigger writes them, so the insight detail projects a real window while the planted rule names and uuids stay raw.
     */
    private static void seedCounterSamples(Connection c, Estate e, List<PolicySnapshot.Rule> rules) throws Exception {
        Instant base = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            for (int i = 0; i < 3; i++) {
                String at = base.minus(Duration.ofHours(18 - 6L * i)).toString();
                exec(c, "insert into policy_counter_collection(policy_id, snapshot_collected_at, evidence_at, outcome, targets_expected, sample_count) "
                        + "values (?, ?::timestamptz, ?::timestamptz, 'SAMPLED', 2, ?)", e.policyId(), at, at, rules.size());
                for (var rule : rules) {
                    exec(c, "insert into policy_counter_sample(policy_id, rule_key, target_ref, evidence_at, hits, marker, collection_id) "
                            + "select ?, sha256(convert_to(?, 'UTF8')), sha256(convert_to('mds', 'UTF8')), ?::timestamptz, 0, ?, collection_id "
                            + "from policy_counter_collection where policy_id = ? and snapshot_collected_at = ?::timestamptz",
                            e.policyId(), "uuid:" + rule.uuid(), at, i == 0 ? "FIRST_SAMPLE" : "CONTINUES", e.policyId(), at);
                }
            }
            String missed = base.minus(Duration.ofHours(3)).toString();
            exec(c, "insert into policy_counter_collection(policy_id, snapshot_collected_at, outcome, reason, sample_count) "
                    + "values (?, ?::timestamptz, 'NOT_SAMPLED', 'HITS_NOT_COLLECTED', 0)", e.policyId(), missed);
        });
    }

    /**
     * A Palo Alto package (policy_insights_p2: the proposal route answers Palo Alto). The device-group pre phase holds
     * r1 (zones A+B to untrust, the /32 host), a zone-disjoint deny and r3 (zone A to untrust, the /29 holding the host)
     * with the same readable profile group, log forwarding and log flags, so r3 is an accepted SAFE move above r1 inside
     * its own device group and phase. A parent device group's post phase holds one more rule that must stay where it is.
     * Section and rule ids are hashed references the way the Panorama mapper builds them; every name is raw.
     */
    private static void seedPanPolicy(Connection c, Estate e) throws Exception {
        PanPackage p = e.panPackage();
        String objectLo = PolicySnapshot.ref(p.policyId(), "address", p.objectLoName());
        String objectNet = PolicySnapshot.ref(p.policyId(), "address", p.objectNetName());
        String service = PolicySnapshot.ref(p.policyId(), "service", "svc-https");
        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicySnapshot.PolicyObject("any", "any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put(objectLo, new PolicySnapshot.PolicyObject(objectLo, p.objectLoName(), "address", List.of(),
                List.of("ip-netmask: " + p.addressLo() + "/32"), "RESOLVED"));
        objects.put(objectNet, new PolicySnapshot.PolicyObject(objectNet, p.objectNetName(), "address", List.of(),
                List.of("ip-netmask: " + p.addressNet() + "/29"), "RESOLVED"));
        objects.put(service, new PolicySnapshot.PolicyObject(service, "svc-https", "service", List.of(),
                List.of("protocol/tcp/port: 443"), "RESOLVED"));
        String pre = PolicySnapshot.ref(p.policyId(), p.deviceGroup(), "pre-rulebase");
        String post = PolicySnapshot.ref(p.policyId(), p.parentGroup(), "post-rulebase");
        String comment = "opened by " + e.principal() + " for " + e.pan().hostname() + " (" + e.transit() + ")";
        var r1 = panRule(pre, 1, p.ruleBroad(), "allow", List.of(e.zoneA(), e.zoneB()), List.of(p.zoneUntrust()), objectLo, service, p, comment);
        var deny = panRule(pre, 2, p.ruleDeny(), "deny", List.of(p.zoneUntrust()), List.of(p.zoneUntrust()), "any", service, p, comment);
        var r3 = panRule(pre, 3, p.ruleSpecific(), "allow", List.of(e.zoneA()), List.of(p.zoneUntrust()), objectNet, service, p, comment);
        var r4 = panRule(post, 1, p.rulePost(), "allow", List.of(e.zoneB()), List.of(p.zoneUntrust()), objectNet, service, p, comment);
        // r5 transitions enabled -> disabled across two stored collections and carries a V208 MATCHED link naming the planted principal.
        var r5Enabled = panRule(post, 2, p.rulePost() + "-off", "deny", List.of(e.zoneB()), List.of(p.zoneUntrust()), objectLo, service, p, comment);
        var r5Disabled = new PolicySnapshot.Rule(r5Enabled.id(), r5Enabled.uuid(), r5Enabled.number(), r5Enabled.name(), false,
                r5Enabled.source(), r5Enabled.destination(), r5Enabled.service(), r5Enabled.application(),
                r5Enabled.action(), r5Enabled.log(), r5Enabled.comment(), r5Enabled.extras());
        String dgId = "dg-" + UUID.randomUUID();
        Instant now = Instant.now();
        Instant t0 = now.minus(Duration.ofDays(90));
        Instant t1 = now.minus(Duration.ofDays(45));
        var initialMeta = new PolicySnapshot.Metadata(p.policyId(), e.pan().id(), e.pan().hostname(), "PAN",
                dgId, p.deviceGroup(), p.policyName(), t0.toString(), null, List.of());
        var initialSnapshot = new PolicySnapshot(initialMeta, List.of(
                new PolicySnapshot.Section(pre, "Pre rules", p.deviceGroup(), null, List.of(r1, deny, r3)),
                new PolicySnapshot.Section(post, "Post rules", p.parentGroup(), null, List.of(r4, r5Enabled))), objects);
        var disabledMeta = new PolicySnapshot.Metadata(p.policyId(), e.pan().id(), e.pan().hostname(), "PAN",
                dgId, p.deviceGroup(), p.policyName(), t1.toString(), null, List.of());
        var disabledSnapshot = new PolicySnapshot(disabledMeta, List.of(
                new PolicySnapshot.Section(pre, "Pre rules", p.deviceGroup(), null, List.of(r1, deny, r3)),
                new PolicySnapshot.Section(post, "Post rules", p.parentGroup(), null, List.of(r4, r5Disabled))), objects);
        var metadata = new PolicySnapshot.Metadata(p.policyId(), e.pan().id(), e.pan().hostname(), "PAN",
                dgId, p.deviceGroup(), p.policyName(), now.toString(), null, List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(
                new PolicySnapshot.Section(pre, "Pre rules", p.deviceGroup(), null, List.of(r1, deny, r3)),
                new PolicySnapshot.Section(post, "Post rules", p.parentGroup(), null, List.of(r4, r5Disabled))), objects);
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            exec(c, "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, ?::timestamptz, ?::jsonb, ?::jsonb)",
                    p.policyId(), t0.toString(), JSON.writeValueAsString(initialMeta), JSON.writeValueAsString(initialSnapshot));
            exec(c, "update policy_snapshot set collected_at = ?::timestamptz, metadata = ?::jsonb, snapshot = ?::jsonb where policy_id = ?",
                    t1.toString(), JSON.writeValueAsString(disabledMeta), JSON.writeValueAsString(disabledSnapshot), p.policyId());
            exec(c, "insert into policy_change_actor_link(revision_id, state, admin_count, candidate_names, resolved_job_id) "
                    + "select revision_id, 'MATCHED', 1, ?::jsonb, 'job-pan-actor' from policy_rule_history "
                    + "where policy_id = ? and rule_id = ? and not initial_capture order by revision_id desc limit 1",
                    JSON.writeValueAsString(List.of(e.principal())), p.policyId(), r5Disabled.id());
            exec(c, "update policy_snapshot set collected_at = ?::timestamptz, metadata = ?::jsonb, snapshot = ?::jsonb where policy_id = ?",
                    now.toString(), JSON.writeValueAsString(metadata), JSON.writeValueAsString(snapshot), p.policyId());
        });
        ids.put("panMovedRuleId", r3.id());
    }

    private static PolicySnapshot.Rule panRule(String section, int number, String name, String action, List<String> from,
            List<String> to, String source, String service, PanPackage p, String comment) {
        String uuid = UUID.randomUUID().toString();
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("from", from);
        extras.put("to", to);
        extras.put("profile-setting/group", List.of(p.profileGroup()));
        extras.put("log-setting", List.of(p.logSetting()));
        extras.put("target/negate", List.of("no"));
        return new PolicySnapshot.Rule(PolicySnapshot.ref(section, uuid), uuid, number, name, true, cell(source), cell("any"),
                cell(service), cell("any"), action, "start=no, end=yes", comment, extras);
    }

    /**
     * One stored offline analysis (V146): the aggregate shape {@code OfflineAnalysis} writes, with the uploader, a file
     * name that names a host, and a rule result carrying rule, section and object names and observed addresses.
     */
    private static void seedOfflineAnalysis(Connection c, Estate e) throws Exception {
        String analysis = "oa-" + UUID.randomUUID();
        Map<String, Object> usage = new LinkedHashMap<>();
        usage.put("dimension", "source");
        usage.put("objectId", ids.get("objectAId"));
        usage.put("name", e.objectAName());
        usage.put("parentId", null);
        usage.put("depth", 0);
        usage.put("state", "USED");
        usage.put("flowCount", 40L);
        usage.put("reason", "");
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", ids.get("ruleOneId"));
        rule.put("name", e.ruleOne());
        rule.put("number", 1);
        rule.put("action", "Accept");
        rule.put("sectionId", "section-1");
        rule.put("sectionName", e.sectionName());
        rule.put("flowCount", 40L);
        rule.put("firstTime", "2026-11-01T00:00:00Z");
        rule.put("lastTime", "2026-11-20T00:00:00Z");
        rule.put("distinctSources", 1);
        rule.put("distinctDestinations", 1);
        rule.put("distinctServices", 1);
        rule.put("topObserved", List.of(Map.of("observedSource", e.objectAddress(), "count", 25L),
                Map.of("observedDestination", e.transit(), "count", 30L), Map.of("observedService", "tcp/443", "count", 40L)));
        rule.put("zeroTraffic", "");
        rule.put("severity", "LOW");
        rule.put("unseenMembers", List.of(Map.of("memberId", ids.get("objectAId"), "name", e.objectBName(), "dimension", "source")));
        rule.put("narrowing", Map.of("memberStatus", "RESOLVED", "observedSource", List.of(e.objectAddress() + "/32"),
                "observedDestination", List.of(e.transit() + "/32"), "observedService", List.of("tcp/443"),
                "coveragePercent", 100, "coveredFlows", 40L));
        rule.put("objectUsage", List.of(usage));
        Map<String, Object> aggregates = new LinkedHashMap<>();
        aggregates.put("mode", "ONE_RULE");
        aggregates.put("ruleId", ids.get("ruleOneId"));
        aggregates.put("otherRuleRows", 3L);
        aggregates.put("policyId", e.policyId());
        aggregates.put("collectedAt", Instant.now().toString());
        aggregates.put("rowCount", 120L);
        aggregates.put("invalidRows", 2L);
        aggregates.put("flowCount", 118L);
        aggregates.put("attributedFlows", 40L);
        aggregates.put("periodStart", "2026-11-01T00:00:00Z");
        aggregates.put("periodEnd", "2026-11-20T00:00:00Z");
        aggregates.put("parseStats", List.of(Map.of("statReason", "ok", "count", 118L)));
        aggregates.put("unknownStats", List.of(Map.of("statReason", "no deciding rule", "count", 3L)));
        aggregates.put("verdictStats", List.of(Map.of("statReason", "ALLOWED", "count", 40L)));
        aggregates.put("agreementCount", 0L);
        aggregates.put("disagreementCount", 0L);
        aggregates.put("comparisonUnknownCount", 0L);
        aggregates.put("comparisonEnabled", false);
        aggregates.put("rules", List.of(rule));
        audited(c, e.principal(), "policy_offline_write", () -> exec(c,
                "insert into policy_offline_analysis(analysis_id, policy_id, uploader, file_name, aggregates) "
                        + "values (?, ?, ?, ?, ?::jsonb)",
                analysis, e.policyId(), e.principal(), e.uploadName(), JSON.writeValueAsString(aggregates)));
        ids.put("analysisId", analysis);
    }

    /**
     * One path validation (V188): MATCH, MISMATCH and NOT_EVALUABLE hops with enum checks, and a pending hop whose
     * transient plan names zones, a virtual router, a rule and addresses (the read never returns a plan).
     */
    private static void seedPathValidation(Connection c, Estate e) throws Exception {
        String pending = Ui2Rows.insertJob(c, e.pan().id());
        String validation = "pv-" + UUID.randomUUID();
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("destination", e.transit());
        plan.put("source", e.objectAddress());
        plan.put("virtualRouter", e.virtualRouter());
        plan.put("fromZone", e.zoneA());
        plan.put("toZone", e.zoneB());
        plan.put("rule", e.ruleOne());
        plan.put("serial", e.pan().serial());
        plan.put("hostname", e.pan().hostname());
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            exec(c, "insert into path_validation(validation_id, submitted_by, topology_snapshot_id, path_verdict, hop_count, "
                    + "hops_not_validated) values (?, ?, ?, 'ALLOWED', 4, 1)", validation, e.principal(), "tps-" + UUID.randomUUID());
            hop(c, validation, 1, "check_point", e.cpA().id(), "MATCH",
                    "[{\"check\":\"CP_ROUTE\",\"result\":\"MATCH\",\"reason\":\"ROUTE_AGREES\"}]", new String[0]);
            hop(c, validation, 2, "palo_alto", e.pan().id(), "MISMATCH",
                    "[{\"check\":\"PAN_FIB\",\"result\":\"MISMATCH\",\"reason\":\"EGRESS_DIFFERS\"},"
                            + "{\"check\":\"PAN_SECURITY\",\"result\":\"MATCH\",\"reason\":\"RULE_AGREES\"}]",
                    new String[] {"EGRESS_DIFFERS"});
            hop(c, validation, 3, "other", null, "NOT_EVALUABLE", "[]", new String[] {"NO_MANAGED_DEVICE"});
            exec(c, "insert into path_validation_hop(validation_id, ordinal, branch_id, hop_index, node_id, vendor, device_id, "
                    + "job_id, plan, result, checks, reasons) values (?, 4, 'b1', 4, ?, 'palo_alto', ?, ?, ?::jsonb, 'PENDING', "
                    + "'[]'::jsonb, '{}'::text[])", validation, "tn-" + hex(10), e.pan().id(), pending, JSON.writeValueAsString(plan));
        });
        ids.put("validationId", validation);
    }

    private static void hop(Connection c, String validation, int ordinal, String vendor, String deviceId, String result,
            String checks, String[] reasons) throws SQLException {
        exec(c, "insert into path_validation_hop(validation_id, ordinal, branch_id, hop_index, node_id, vendor, device_id, result, "
                + "checks, reasons, evaluated_at) values (?, ?, 'b1', ?, ?, ?, ?, ?, ?::jsonb, ?, now())",
                validation, ordinal, ordinal, "tn-" + hex(10), vendor, deviceId, result, checks,
                c.createArrayOf("text", reasons));
    }

    /**
     * Two topology link overrides (V186): an active one whose two ends name raw contexts and interfaces on a Check Point
     * member and a Palo Alto firewall with an assumed subnet and a note naming hosts, and a revoked one.
     */
    private static void seedTopologyOverrides(Connection c, Estate e) throws Exception {
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            exec(c, "insert into topology_link_override(override_id, action, link_kind, a_device_id, a_context, a_interface_name, "
                    + "b_device_id, b_context, b_interface_name, assumed_subnet, reason_code, note, created_by) "
                    + "values (?, 'FORCE_LINK', 'STATIC_L3', ?, ?, ?, ?, ?, ?, ?, 'UNMANAGED_INTERMEDIATE_DEVICE', ?, ?)",
                    "tlo-" + UUID.randomUUID(), e.cpA().id(), e.contextA(), e.ifaceA(), e.pan().id(), e.contextB(), e.ifaceB(),
                    e.subnet(), e.note(), e.principal());
            exec(c, "insert into topology_link_override(override_id, action, link_kind, a_device_id, a_context, a_interface_name, "
                    + "b_device_id, b_context, b_interface_name, reason_code, note, created_by, revoked_at, revoked_by) "
                    + "values (?, 'SUPPRESS_LINK', 'IPSEC_TUNNEL', ?, ?, ?, ?, ?, ?, 'TUNNEL', ?, ?, now(), ?)",
                    "tlo-" + UUID.randomUUID(), e.cpB().id(), e.contextA(), e.ifaceA(), e.pan().id(), e.contextB(), e.ifaceB(),
                    "removed by " + e.principal() + " for " + e.cpB().hostname(), e.principal(), e.principal());
        });
    }

    /**
     * System-log ledger rows of the first Check Point member (V160, V166, V167): a cursor whose stored file family names a
     * path with the host name, two runs, an HCP report file, and two Spike directories (a collected one with its archive
     * file and a skipped one) whose name class and member class carry a host name.
     */
    private static void seedSystemLogs(Connection c, Estate e) throws Exception {
        String job = Ui2Rows.opaqueId("job");
        String hcpFile = "slf-" + UUID.randomUUID();
        String spikeFile = "slf-" + UUID.randomUUID();
        String family = JSON.writeValueAsString(List.of(Map.of("name", "/var/log/messages-" + e.cpA().hostname(), "inode", "42",
                "size", 4096, "mtime", 1_700_000_000)));
        String members = JSON.writeValueAsString(Map.of("file:" + e.spikeDirectory(), Map.of("count", 3, "bytes", 900, "fetched", 3),
                "dir:logs", Map.of("count", 1, "bytes", 0, "fetched", 0)));
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            for (String source : List.of("cp_messages", "cp_fwd_elg")) {
                exec(c, "insert into system_log_cursor(device_id, source_key, inode, offset_bytes, anchor_hmac, family_snapshot, "
                        + "device_epoch_at_read, fast_rotating, retention_horizon_seconds, updated_job_id) "
                        + "values (?, ?, '42', 4096, ?, ?::jsonb, 1700000000, false, 86400, ?)",
                        e.cpA().id(), source, "a".repeat(64), family, job);
                exec(c, "insert into system_log_run(run_id, device_id, job_id, source_key, outcome, bytes_read, bytes_stored, "
                        + "reads_issued, duration_ms, detail) values (?, ?, ?, ?, 'COLLECTED', 4096, 4096, 1, 5, ?::jsonb)",
                        UUID.randomUUID().toString(), e.cpA().id(), job, source,
                        JSON.writeValueAsString(Map.of("note", "read from " + e.cpA().hostname())));
            }
            // The HCP archive is a real encrypted tar.gz whose members are named after the planted host and its address, so
            // the masked member listing is proven against the raw values the sweep counts (section 12: names never raw).
            var hcpArchive = hcpArchiveWithPlantedNames(e);
            for (String[] file : new String[][] {{hcpFile, "cp_hcp_report"}, {spikeFile, "cp_spike_data"}}) {
                boolean hcp = "cp_hcp_report".equals(file[1]);
                exec(c, "insert into system_log_file(file_id, device_id, kind, job_id, remote_name_hmac, name_time, size, mtime, "
                        + "status, flags, artefact_ref, wrapped_data_key, content_hmac, ciphertext_bytes, expires_at) "
                        + "values (?, ?, ?, ?, ?, now() - interval '1 day', 2048, 1700000000, 'STORED', '{}'::text[], ?, ?, ?, "
                        + "2100, now() + interval '30 days')",
                        file[0], e.cpA().id(), file[1], job, hex(32),
                        hcp ? hcpArchive.ref().value() : "art-" + e.cpA().hostname(),
                        hcp ? hcpArchive.wrappedDataKey() : new byte[60], hex(32));
            }
            exec(c, "insert into system_log_spike_directory(directory_id, device_id, name_hmac, name_class, mtime, state, "
                    + "member_count, fetched_files, member_bytes, fetched_bytes, members, file_id, job_id) "
                    + "values (?, ?, ?, ?, 1700000000, 'COLLECTED', 4, 3, 900, 900, ?::jsonb, ?, ?)",
                    "spd-" + UUID.randomUUID(), e.cpA().id(), hex(32), e.spikeDirectory(), members, spikeFile, job);
            exec(c, "insert into system_log_spike_directory(directory_id, device_id, name_hmac, name_class, mtime, state, "
                    + "member_count, fetched_files, member_bytes, fetched_bytes, members, job_id) "
                    + "values (?, ?, ?, 'spike_YYYYMMDD', 1700000100, 'TOO_LARGE', 9, 0, 999999, 0, '{}'::jsonb, ?)",
                    "spd-" + UUID.randomUUID(), e.cpA().id(), hex(32), job);
        });
    }

    /** Stores a gzip tar (as built, as the collector stores an HCP archive) with members that carry the planted host and address. */
    private static com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore.ArtefactMetadata hcpArchiveWithPlantedNames(
            Estate e) throws Exception {
        var built = new java.io.ByteArrayOutputStream();
        try (var tar = new com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter(
                new java.util.zip.GZIPOutputStream(built))) {
            tar.file("hcp/" + e.cpA().hostname() + "/report_" + e.cpA().address() + ".txt", new byte[] {'o', 'k'});
            tar.file("hcp/summary.txt", new byte[] {'o', 'k'});
        }
        try (var handle = archiveStore.open(e.cpA().id(), "job-hcp", "check_point", false)) {
            handle.sink().write(built.toByteArray());
            return handle.finish();
        }
    }

    /** One sanitizer job and one revert job created by the administrator (V156): state and counts only, no file name. */
    private static void seedSanitizer(Connection c, Estate e) throws Exception {
        String job = UUID.randomUUID().toString();
        String revert = UUID.randomUUID().toString();
        audited(c, e.principal(), Ui2Rows.ACTION, () -> {
            exec(c, "insert into sanitize_job(job_id, created_by, state, file_type, input_bytes, output_bytes, counts, "
                    + "output_state, vault_entries, vault_expires_at, wrapped_data_key, key_id) values (?, ?, 'SUCCEEDED', 'csv', "
                    + "2048, 2048, '{\"address\":3}'::jsonb, 'READY', 3, now() + interval '30 days', ?, 'k1')",
                    job, e.principal(), new byte[60]);
            exec(c, "insert into sanitize_revert_job(revert_id, created_by, scope, source_job_id, state, file_type, input_bytes, "
                    + "output_bytes, counts, output_state) values (?, ?, 'ONE_JOB', ?, 'SUCCEEDED', 'csv', 2048, 2048, "
                    + "'{\"address\":3}'::jsonb, 'READY')", revert, e.principal(), job);
        });
        ids.put("sanitizeJobId", job);
        ids.put("sanitizeRevertId", revert);
    }

    @FunctionalInterface
    private interface Work {
        void run() throws Exception;
    }

    private static void audited(Connection c, String actor, String action, Work work) throws Exception {
        c.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(c, actor, action);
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

    // ------------------------------------------------------------------ leak counting (copied from the neighbouring sweeps)

    static List<Pattern> forms(String value, ValueClass cls) {
        List<Pattern> out = new ArrayList<>();
        if (cls == ValueClass.ADDRESS && value.contains(":")) {
            Set<String> spellings = new TreeSet<>();
            spellings.add(value);
            try {
                byte[] bytes = java.net.InetAddress.getByName(value).getAddress();
                StringBuilder full = new StringBuilder();
                StringBuilder unpadded = new StringBuilder();
                for (int i = 0; i < 16; i += 2) {
                    int group = ((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff);
                    if (i > 0) { full.append(':'); unpadded.append(':'); }
                    full.append(String.format(Locale.ROOT, "%04x", group));
                    unpadded.append(Integer.toHexString(group));
                }
                spellings.add(full.toString());
                spellings.add(unpadded.toString());
            } catch (java.net.UnknownHostException e) {
                throw new IllegalStateException("seeded IPv6 literal did not parse", e);
            }
            for (String s : spellings) {
                out.add(Pattern.compile("(?<![0-9a-f:])" + Pattern.quote(s) + "(?![0-9a-f:])", Pattern.CASE_INSENSITIVE));
            }
        } else if (cls == ValueClass.ADDRESS) {
            // dotted form, not as the prefix of a longer address (192.0.2.1 inside 192.0.2.10)
            out.add(Pattern.compile("(?<![0-9.])" + Pattern.quote(value) + "(?![0-9])"));
            out.add(Pattern.compile("(?<![0-9-])" + Pattern.quote(value.replace('.', '-')) + "(?![0-9])"));
        } else {
            out.add(Pattern.compile(Pattern.quote(value), Pattern.CASE_INSENSITIVE));
        }
        return out;
    }

    static Map<ValueClass, Integer> count(String body, Map<String, ValueClass> raw) {
        Map<ValueClass, Integer> found = new TreeMap<>();
        for (var entry : raw.entrySet()) {
            int n = 0;
            for (Pattern p : forms(entry.getKey(), entry.getValue())) {
                Matcher m = p.matcher(body);
                while (m.find()) n++;
            }
            if (n > 0) found.merge(entry.getValue(), n, Integer::sum);
        }
        return found;
    }

    /** Where a planted value survives: JSON field paths (array indexes dropped) with the value class, never the value. */
    static Set<String> locate(JsonNode node, String path, Map<String, ValueClass> raw) {
        Set<String> out = new TreeSet<>();
        if (node.isObject()) {
            node.fields().forEachRemaining(f -> out.addAll(locate(f.getValue(), path + "." + f.getKey(), raw)));
        } else if (node.isArray()) {
            node.forEach(item -> out.addAll(locate(item, path + "[]", raw)));
        } else if (node.isValueNode()) {
            count(node.asText(), raw).forEach((cls, n) -> out.add(path + " " + cls));
        }
        return out;
    }

    // ------------------------------------------------------------------ HTTP (copied from the neighbouring sweeps)

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();

    /** Per-request timeout: 30 s by default; the shared runner sets UI2_TEST_HTTP_TIMEOUT_S (30..600). */
    private static final Duration REQUEST_TIMEOUT = requestTimeout(System.getenv("UI2_TEST_HTTP_TIMEOUT_S"));

    static Duration requestTimeout(String seconds) {
        if (seconds == null || seconds.isBlank()) return Duration.ofSeconds(30);
        int value = Integer.parseInt(seconds.strip());
        if (value < 30 || value > 600) throw new IllegalArgumentException("UI2_TEST_HTTP_TIMEOUT_S outside 30..600");
        return Duration.ofSeconds(value);
    }

    record Resp(int status, String body) {
    }

    private static Resp get(String target, String cookie) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + target))
                .timeout(REQUEST_TIMEOUT).header("Accept", "application/json, text/plain, */*");
        if (cookie != null) request.header("Cookie", "ui2_session=" + cookie);
        HttpResponse<byte[]> response = HTTP.send(request.GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        return new Resp(response.statusCode(), new String(response.body(), StandardCharsets.UTF_8));
    }

    private static Resp postJson(String target, String cookie, String csrf, Object payload) throws Exception {
        String origin = "http://127.0.0.1:" + port;
        var request = HttpRequest.newBuilder(URI.create(origin + target))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json, text/plain, */*")
                .header("Content-Type", "application/json")
                .header("Origin", origin)
                .header("X-CSRF-Token", csrf);
        if (cookie != null) request.header("Cookie", "ui2_session=" + cookie);
        HttpResponse<byte[]> response = HTTP.send(
                request.POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(payload))).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        return new Resp(response.statusCode(), new String(response.body(), StandardCharsets.UTF_8));
    }

    private static String csrfToken(String cookie) throws Exception {
        Resp status = get("/session/status", cookie);
        assertEquals(200, status.status(), "aiview /session/status");
        String csrf = tree(status).path("csrf_token").asText("");
        assertFalse(csrf.isBlank(), "csrf_token present");
        return csrf;
    }

    private static String login() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(REQUEST_TIMEOUT).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of("username", "aiview", "password", "aiview"))))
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

    // ------------------------------------------------------------------ the sweep

    private static String url(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static JsonNode tree(Resp response) throws Exception {
        return JSON.readTree(response.body());
    }

    @Test
    void noPlantedRawValueSurvivesInInsightsOfflineTopologyAndSystemLogPlanes() throws Exception {
        String cookie = login();
        Estate e = estate;

        // The routes exist in the shared aiview enumeration under these templates (guards drift of the table above).
        Set<String> enumerated = new TreeSet<>();
        for (var ep : AiviewReachableRoutes.all()) {
            if (ep.method().equals("GET")) enumerated.add("GET " + ep.pathTemplate());
        }
        for (String route : COVERED) assertTrue(enumerated.contains(route), "route is enumerated: " + route);
        for (String route : REFUSED) assertTrue(enumerated.contains(route), "route is enumerated: " + route);

        String policy = "/api/v2/policy/policies/" + url(e.policyId());
        String device = "/api/v2/system-logs/" + url(e.cpA().id());
        Map<String, String> targets = new LinkedHashMap<>();
        Map<String, Resp> responses = new LinkedHashMap<>();

        targets.put(INSIGHTS, policy + "/insights");
        responses.put(INSIGHTS, get(targets.get(INSIGHTS), cookie));
        assertEquals(200, responses.get(INSIGHTS).status(), INSIGHTS);
        JsonNode insights = tree(responses.get(INSIGHTS));
        assertTrue(insights.path("supported").asBoolean(), "the package is a supported Check Point package");
        assertTrue(insights.path("total").asInt() > 0 && insights.path("insights").size() > 0, "insight list is non-empty");
        String insightId = insights.path("insights").get(0).path("insightId").asText();
        assertTrue(insightId.matches("[0-9a-f-]{36}"), "an insight id the detail route accepts");

        targets.put(INSIGHT, policy + "/insight?insightId=" + url(insightId));
        responses.put(INSIGHT, get(targets.get(INSIGHT), cookie));
        assertEquals(200, responses.get(INSIGHT).status(), INSIGHT);
        JsonNode detail = tree(responses.get(INSIGHT));
        assertFalse(detail.path("insight").isMissingNode() || detail.path("insight").isEmpty(), "insight detail is non-empty");
        assertTrue(detail.path("rules").size() > 0 && detail.path("ruleObjects").size() > 0, "insight detail names rules and objects");

        // Policy Insights S7 (CS-14): the detail projects the stored counter samples of the rules it names, masked for aiview: closed words, counts
        // and evidence times only, a Check Point window worded as a retention-period total and never above INDICATED, no key, target or digest.
        JsonNode counterSamples = detail.path("counterSamples");
        assertEquals("READ", counterSamples.path("sampleState").asText());
        assertEquals("RETENTION_PERIOD_TOTAL", counterSamples.path("counterQuantity").asText());
        assertEquals(3, counterSamples.path("collections").path("sampled").asInt());
        assertEquals(1, counterSamples.path("collections").path("notSampled").asInt());
        assertEquals("HITS_NOT_COLLECTED", counterSamples.path("collections").path("notSampledReasons").get(0).path("sampleReason").asText());
        assertTrue(counterSamples.path("rules").size() > 0, "the detail names rules that carry samples");
        for (JsonNode sampled : counterSamples.path("rules")) {
            assertEquals("SAMPLES", sampled.path("ruleSampleState").asText());
            assertEquals(3, sampled.path("sampleCount").asInt());
            assertEquals(Duration.ofHours(12).getSeconds(), sampled.path("windowSeconds").asLong());
            assertEquals(1, sampled.path("targetsCovered").asInt());
            assertEquals(0, sampled.path("windowBreakCount").asInt());
            assertEquals("INDICATED", sampled.path("sampleGrade").asText());
            assertTrue(sampled.path("evidenceAgeSeconds").asLong() >= Duration.ofHours(6).getSeconds(), "the age is the age of the newest sample");
            assertTrue(sampled.path("newestEvidenceAt").asText().endsWith("Z"));
        }
        String samplesText = counterSamples.toString().toLowerCase(Locale.ROOT);
        assertFalse(samplesText.contains("reset"), "a Check Point window is a retention-period total, never a reset claim");
        for (String forbidden : List.of("rulekey", "rule_key", "targetref", "target_ref", "policyid", e.policyId().toLowerCase(Locale.ROOT)))
            assertFalse(samplesText.contains(forbidden), forbidden);
        assertFalse(samplesText.contains(sha256Hex("mds")), "no target digest");
        assertFalse(samplesText.contains(sha256Hex("uuid:" + ids.get("ruleOneUuid"))), "no rule key digest");

        // Lane R-1: verify Check Point I8 (FIRST_COLLECTION + VENDOR_STAMPED) and I9 (EXPIRED) and Palo Alto I8 (OBSERVED + V208 MATCHED)
        // in both list and detail responses, and include every response in the planted-identity sweep below.
        String cpI8Id = null;
        String cpI9Id = null;
        for (JsonNode row : insights.path("insights")) {
            if ("I8".equals(row.path("insightType").asText())) {
                cpI8Id = row.path("insightId").asText();
                assertEquals("FIRST_COLLECTION", row.path("counter").path("disabledSinceState").asText());
                assertTrue(row.path("counter").path("disabledSinceMarker").asText().startsWith("Disabled at first collection "));
                assertTrue(row.path("counter").path("observedDisabledDays").isNull());
                assertEquals("VENDOR_STAMPED", row.path("counter").path("attributionState").asText());
            } else if ("I9".equals(row.path("insightType").asText())) {
                cpI9Id = row.path("insightId").asText();
                assertEquals("EXPIRED", row.path("counter").path("scheduleSubKind").asText());
            }
        }
        assertTrue(cpI8Id != null && cpI9Id != null, "seeded Check Point package yields I8 and I9");
        assertEquals(1, insights.path("byScheduleSubKind").path("EXPIRED").asInt());
        responses.put(INSIGHT_CP_I8, get(policy + "/insight?insightId=" + url(cpI8Id), cookie));
        assertEquals(200, responses.get(INSIGHT_CP_I8).status(), INSIGHT_CP_I8);
        responses.put(INSIGHT_CP_I9, get(policy + "/insight?insightId=" + url(cpI9Id), cookie));
        assertEquals(200, responses.get(INSIGHT_CP_I9).status(), INSIGHT_CP_I9);

        String panPolicy = "/api/v2/policy/policies/" + url(e.panPackage().policyId());
        responses.put(INSIGHTS_PAN, get(panPolicy + "/insights", cookie));
        assertEquals(200, responses.get(INSIGHTS_PAN).status(), INSIGHTS_PAN);
        JsonNode panInsights = tree(responses.get(INSIGHTS_PAN));
        String panI8Id = null;
        for (JsonNode row : panInsights.path("insights")) {
            if ("I8".equals(row.path("insightType").asText())) {
                panI8Id = row.path("insightId").asText();
                assertEquals("OBSERVED", row.path("counter").path("disabledSinceState").asText());
                assertTrue(row.path("counter").path("observedDisabledDays").asLong() >= 44L);
                assertEquals("MATCHED", row.path("counter").path("attributionState").asText());
                assertFalse(row.path("counter").path("actorName").asText().isBlank());
            }
        }
        assertTrue(panI8Id != null, "seeded Palo Alto package yields I8");
        responses.put(INSIGHT_PAN_I8, get(panPolicy + "/insight?insightId=" + url(panI8Id), cookie));
        assertEquals(200, responses.get(INSIGHT_PAN_I8).status(), INSIGHT_PAN_I8);

        targets.put(PROPOSAL, policy + "/proposal");
        responses.put(PROPOSAL, get(targets.get(PROPOSAL), cookie));
        assertEquals(200, responses.get(PROPOSAL).status(), PROPOSAL);
        JsonNode proposal = tree(responses.get(PROPOSAL));
        assertTrue(proposal.path("supported").asBoolean(), "proposal route supports Check Point");
        assertTrue(proposal.path("accepted").asInt() >= 1 && proposal.path("steps").size() >= 1,
                "seeded Check Point package yields at least one accepted move");
        assertTrue(proposal.path("order").size() >= 1, "proposal order includes the moved section");

        // policy_insights_p2: the same route answers a stored Palo Alto package, masked for aiview.
        targets.put(PROPOSAL_PAN, "/api/v2/policy/policies/" + url(e.panPackage().policyId()) + "/proposal");
        responses.put(PROPOSAL_PAN, get(targets.get(PROPOSAL_PAN), cookie));
        assertEquals(200, responses.get(PROPOSAL_PAN).status(), PROPOSAL_PAN);
        JsonNode panProposal = tree(responses.get(PROPOSAL_PAN));
        assertEquals("PAN", panProposal.path("vendor").asText());
        assertTrue(panProposal.path("supported").asBoolean(), "proposal route supports Palo Alto");
        assertTrue(panProposal.path("accepted").asInt() >= 1, "seeded Palo Alto package yields at least one accepted move");
        assertEquals(ids.get("panMovedRuleId"), panProposal.path("steps").get(0).path("subject").path("ruleId").asText());
        assertEquals("SAFE", panProposal.path("steps").get(0).path("result").asText());
        assertEquals(1, panProposal.path("order").size(), "only the device group's pre phase changed");
        PanPackage pan = e.panPackage();
        String panBody = responses.get(PROPOSAL_PAN).body();
        for (String planted : List.of(pan.deviceGroup(), pan.parentGroup(), pan.zoneUntrust(), e.zoneA(), e.zoneB(),
                pan.ruleBroad(), pan.ruleDeny(), pan.ruleSpecific(), pan.rulePost(), pan.objectLoName(), pan.objectNetName(),
                pan.profileGroup(), pan.logSetting(), pan.policyName(), e.pan().hostname())) {
            assertFalse(panBody.toLowerCase(Locale.ROOT).contains(planted.toLowerCase(Locale.ROOT)),
                    "a planted Palo Alto name reached aiview through /proposal");
        }
        assertEquals(Map.of(), count(panBody, e.raw()), "no planted raw value (rule, device group, zone, address) survives");

        // Part R lane R-3: POST /api/v2/policy/policies/{id}/proposals/preview for both Check Point and Palo Alto packages.
        String csrf = csrfToken(cookie);
        String cpMoveRuleId = proposal.path("steps").get(0).path("subject").path("ruleId").asText();
        responses.put(PROPOSAL_PREVIEW, postJson(policy + "/proposals/preview", cookie, csrf, Map.of(
                "moveRuleIds", List.of(cpMoveRuleId, e.ruleOne(), e.cpA().hostname()),
                "mergeSurvivingRuleIds", List.of(e.cpA().address()),
                "acrossSections", false,
                "days", 180)));
        assertEquals(200, responses.get(PROPOSAL_PREVIEW).status(), PROPOSAL_PREVIEW);
        JsonNode cpPreview = tree(responses.get(PROPOSAL_PREVIEW));
        assertTrue(cpPreview.path("supported").asBoolean() && cpPreview.path("accepted").asInt() >= 1,
                "Check Point subset preview accepts the seeded move");

        responses.put(PROPOSAL_PREVIEW_PAN, postJson(
                "/api/v2/policy/policies/" + url(e.panPackage().policyId()) + "/proposals/preview", cookie, csrf, Map.of(
                        "moveRuleIds", List.of(ids.get("panMovedRuleId"), pan.ruleSpecific(), e.pan().hostname()),
                        "mergeSurvivingRuleIds", List.of(),
                        "acrossSections", false,
                        "days", 180)));
        assertEquals(200, responses.get(PROPOSAL_PREVIEW_PAN).status(), PROPOSAL_PREVIEW_PAN);
        JsonNode panPreview = tree(responses.get(PROPOSAL_PREVIEW_PAN));
        assertTrue(panPreview.path("supported").asBoolean() && panPreview.path("accepted").asInt() >= 1,
                "Palo Alto subset preview accepts the seeded move");

        targets.put(OFFLINE_LIST, policy + "/offline-analyses");
        responses.put(OFFLINE_LIST, get(targets.get(OFFLINE_LIST), cookie));
        assertEquals(200, responses.get(OFFLINE_LIST).status(), OFFLINE_LIST);
        assertTrue(tree(responses.get(OFFLINE_LIST)).path("analyses").size() > 0, "offline analysis list is non-empty");

        targets.put(OFFLINE_ONE, "/api/v2/policy/offline-analyses/" + url(ids.get("analysisId")));
        responses.put(OFFLINE_ONE, get(targets.get(OFFLINE_ONE), cookie));
        assertEquals(200, responses.get(OFFLINE_ONE).status(), OFFLINE_ONE);
        JsonNode analysis = tree(responses.get(OFFLINE_ONE));
        assertTrue(analysis.path("rowCount").asLong() > 0 && analysis.path("rules").size() > 0, "offline analysis carries rule usage");

        targets.put(VALIDATION, "/api/v2/path-analysis/validate/" + url(ids.get("validationId")));
        responses.put(VALIDATION, get(targets.get(VALIDATION), cookie));
        assertEquals(200, responses.get(VALIDATION).status(), VALIDATION);
        assertEquals(4, tree(responses.get(VALIDATION)).path("hops").size(), "path validation hops are present");

        targets.put(OVERRIDES, "/api/v2/topology/overrides");
        responses.put(OVERRIDES, get(targets.get(OVERRIDES), cookie));
        assertEquals(200, responses.get(OVERRIDES).status(), OVERRIDES);
        assertEquals(2, tree(responses.get(OVERRIDES)).path("overrides").size(), "topology overrides are present");

        targets.put(SOURCES, device + "/sources");
        responses.put(SOURCES, get(targets.get(SOURCES), cookie));
        assertEquals(200, responses.get(SOURCES).status(), SOURCES);
        assertEquals(2, tree(responses.get(SOURCES)).path("sources").size(), "system-log sources are present");

        targets.put(HCP, device + "/hcp");
        responses.put(HCP, get(targets.get(HCP), cookie));
        assertEquals(200, responses.get(HCP).status(), HCP);
        JsonNode hcpFiles = tree(responses.get(HCP)).path("files");
        assertEquals(1, hcpFiles.size(), "HCP report file is present");
        assertEquals("LISTED", tree(responses.get(HCP)).path("member_listing").asText(), "the member listing is served, masked");
        assertEquals("LISTED", hcpFiles.get(0).path("member_listing_state").asText());
        assertEquals(2, hcpFiles.get(0).path("members").size(), "both planted members are listed");
        String listedNames = hcpFiles.get(0).path("members").toString();
        assertFalse(listedNames.contains(e.cpA().hostname()) || listedNames.contains(e.cpA().address()),
                "a member name is masked for aiview, never the raw host or address: " + listedNames);
        assertTrue(listedNames.contains("hcp/summary.txt"), "a name with no identity is listed as it is");

        targets.put(SPIKE, device + "/spike-data");
        responses.put(SPIKE, get(targets.get(SPIKE), cookie));
        assertEquals(200, responses.get(SPIKE).status(), SPIKE);
        JsonNode spike = tree(responses.get(SPIKE));
        assertEquals(2, spike.path("directories").size(), "spike directories are present");
        assertTrue(spike.path("counts").size() > 0, "spike directory counts are present");

        targets.put(SANITIZE_JOBS, "/api/v2/sanitize/jobs");
        responses.put(SANITIZE_JOBS, get(targets.get(SANITIZE_JOBS), cookie));
        assertEquals(200, responses.get(SANITIZE_JOBS).status(), SANITIZE_JOBS);
        JsonNode permissions = tree(responses.get(SANITIZE_JOBS)).path("permissions");
        assertEquals(3, permissions.size(), "sanitizer permissions are listed");
        permissions.fields().forEachRemaining(p -> assertFalse(p.getValue().asBoolean(), "aiview holds no sanitizer permission: " + p.getKey()));

        targets.put(SANITIZE_JOB, "/api/v2/sanitize/jobs/" + url(ids.get("sanitizeJobId")));
        targets.put(SANITIZE_DOWNLOAD, "/api/v2/sanitize/jobs/" + url(ids.get("sanitizeJobId")) + "/download");
        targets.put(SANITIZE_REVERT, "/api/v2/sanitize/reverts/" + url(ids.get("sanitizeRevertId")));
        for (String refused : REFUSED) {
            responses.put(refused, get(targets.get(refused), cookie));
            assertEquals(403, responses.get(refused).status(), refused + " must refuse aiview");
        }

        Map<String, Map<ValueClass, Integer>> leaks = new TreeMap<>();
        List<String> report = new ArrayList<>();
        int total = 0;
        for (var entry : responses.entrySet()) {
            Map<ValueClass, Integer> found = count(entry.getValue().body(), e.raw());
            if (!found.isEmpty()) leaks.put(entry.getKey(), found);
            total += found.values().stream().mapToInt(Integer::intValue).sum();
            report.add(String.format(Locale.ROOT, "AIVIEW_INSIGHTS_OFFLINE %3d %-62s raw=%s", entry.getValue().status(),
                    entry.getKey(), found.isEmpty() ? "0" : found.toString()));
            if (!found.isEmpty()) {
                locate(tree(entry.getValue()), "$", e.raw()).forEach(where ->
                        report.add("AIVIEW_INSIGHTS_OFFLINE_FIELD " + entry.getKey() + " " + where));
            }
        }
        report.forEach(System.out::println);
        System.out.println("AIVIEW_INSIGHTS_OFFLINE_SUMMARY routes=" + responses.size() + " planted_values=" + e.raw().size()
                + " surviving_raw_occurrences=" + total);

        assertEquals(KNOWN_LEAKS, leaks,
                "planted raw value counts surviving in aiview GET bodies per (route, value class); KNOWN_LEAKS must match exactly");
    }

    /** The counter itself: an address is not matched as the prefix of a longer address, names match case-insensitively. */
    @Test
    void theCounterSeesSpellingsAndNoPrefixMatch() {
        Map<String, ValueClass> raw = Map.of("192.0.2.15", ValueClass.ADDRESS, "2001:db8:ab12::5", ValueClass.ADDRESS,
                "zn-x0a0b0c-core", ValueClass.CONTEXT_OR_INTERFACE);
        assertEquals(Map.of(ValueClass.ADDRESS, 2), count("[\"192.0.2.15\",\"192-0-2-15\",\"192.0.2.150\"]", raw));
        assertEquals(Map.of(ValueClass.ADDRESS, 2), count("2001:db8:ab12:0:0:0:0:5 and 2001:DB8:AB12::5 but not 2001:db8:ab12::55", raw));
        assertEquals(Map.of(ValueClass.CONTEXT_OR_INTERFACE, 1), count("zone ZN-X0A0B0C-CORE", raw));
        assertEquals(Map.of(), count("{\"zone\":\"zone-04\"}", raw));
    }
}
