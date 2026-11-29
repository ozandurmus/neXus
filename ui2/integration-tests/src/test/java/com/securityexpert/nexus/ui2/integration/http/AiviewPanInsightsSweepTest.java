package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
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
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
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
import com.securityexpert.nexus.ui2.persistence.identity.FirstBootIdentityRoleBindingSeeder;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;

/**
 * Sweep of backlog {@code aiview_masking_leak_audit} (AGENTS.md "Mandatory AIView inspection &amp; post-parsing masking
 * law") for the Palo Alto Policy Insights list and detail. A synthetic Palo Alto device-group package with planted raw
 * values in every name-carrying place the insight engines read is written into a real PostgreSQL 16 database, the
 * application is booted, the {@code aiview} persona ({@code role:replay_viewer}) logs in, GETs the routes below and every
 * planted raw value is counted in every body. Output names route, status and value <em>class</em> with a count, never a
 * value.
 *
 * <table>
 *   <caption>Route coverage</caption>
 *   <tr><th>Route</th><th>Plane</th><th>Status</th></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/insights</td><td>Palo Alto insight list (all pages, type and grade filters), plus the unsupported ASA and FortiGate answer</td><td>COVERED</td></tr>
 *   <tr><td>GET /api/v2/policy/policies/{id}/insight?insightId=</td><td>Palo Alto insight detail (at most 40, every type)</td><td>COVERED</td></tr>
 * </table>
 *
 * <p>{@code .../proposal} is not swept for Palo Alto: that route answers Check Point only on this branch.</p>
 *
 * <p>Non-vacuity: the same seed is read by a {@code security_admin} account (the raw view: only {@code replay_viewer} is
 * masked) and every value class must show at least once in those bodies; a class the routes do not carry at all is
 * proven present in the stored snapshot instead and reported, so the aiview count of zero for it rests on that absence.</p>
 *
 * <p>The class is self-contained on purpose (the other sweeps are edited by other lanes): the boot, login, row-insert and
 * body-scan helpers are copies of the neighbouring sweeps'.</p>
 */
class AiviewPanInsightsSweepTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What a planted value is; the only thing about a value this test ever prints. */
    enum ValueClass {
        HOSTNAME, ADDRESS, SERIAL, PRINCIPAL, RULE_NAME, OBJECT_NAME, ZONE_NAME, PROFILE_NAME, DEVICE_GROUP_NAME, COMMENT
    }

    private static final String INSIGHTS = "GET /api/v2/policy/policies/{id}/insights";
    private static final String INSIGHT = "GET /api/v2/policy/policies/{id}/insight";
    private static final String INSIGHTS_ASA = INSIGHTS + " (ASA local snapshot)";
    private static final String INSIGHTS_FGT = INSIGHTS + " (FortiGate local snapshot)";

    /**
     * Surviving raw values per route and value class, found by this sweep. Empty: a new leak, or a larger count, fails the
     * test.
     */
    static final Map<String, Map<ValueClass, Integer>> KNOWN_LEAKS = Map.of();

    private static final int DETAIL_LIMIT = 40;

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static int port;
    private static Path work;
    private static Estate estate;

    // ------------------------------------------------------------------ boot (copied from the neighbouring sweeps)

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("aiview_pan_insights");
        work = Files.createTempDirectory("ui2-aiview-pan-insights-");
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
        seedAdminAccount();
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

    private static String adminUsername;
    private static char[] adminPassword;

    /** A security_admin account for the non-vacuity reads (the raw view: only replay_viewer is masked). */
    private static void seedAdminAccount() {
        adminUsername = "secadmin-" + tag();
        adminPassword = ("pw-" + hex(12) + "-Aa1!").toCharArray();
        FirstBootIdentityRoleBindingSeeder seeder = context.getBean(FirstBootIdentityRoleBindingSeeder.class);
        seeder.seed(List.of(new FirstBootIdentityRoleBindingSeeder.IdentitySpec(adminUsername, adminPassword.clone(),
                List.of(RoleToken.VIEWER, RoleToken.SECURITY_ADMIN))));
    }

    // ------------------------------------------------------------------ the synthetic estate

    private static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    /** A token with at least one letter, so it can never equal a digits-only pseudonym suffix. */
    private static String tag() {
        return "x" + hex(3);
    }

    record Device(String id, String vendor, String role, String hostname, String serial, String address) {
    }

    /** Every planted raw value, generated per run. */
    record Estate(Device panorama, Device fwA, Device fwB, Device asa, Device fgt, String principal, String panPolicyId,
            String deviceGroup, String parentGroup, String blockBase, String otherBase, String zoneA, String zoneB, String zoneC,
            String profileGroup, String profileGroupOther, String logProfile, String scheduleName, String applicationName,
            String lowName, String lowCopyName, String highName, String netName, String hostZeroName, String hostTwoName,
            String otherName, String serviceOneName, String serviceTwoName, String commentToken,
            String asaPolicyHost, String asaIf, String asaObject, String asaAcl, String asaAddress,
            String fgtHost, String fgtPort, String fgtObject, String fgtRule, String fgtAddress,
            Map<String, ValueClass> raw) {

        static Estate generate() {
            int base = 20 + RANDOM.nextInt(150);
            Device panorama = new Device(Ui2Rows.opaqueId("dev"), "palo_alto", "management_server",
                    "pano" + tag() + "-mgr", "0" + hex(6).replaceAll("[a-f]", "7"), "192.0.2." + base);
            Device a = new Device(Ui2Rows.opaqueId("dev"), "palo_alto", "gateway", "FW-TANGO-" + tag().toUpperCase(Locale.ROOT),
                    "0" + hex(6).replaceAll("[a-f]", "5"), "192.0.2." + (base + 1));
            Device b = new Device(Ui2Rows.opaqueId("dev"), "palo_alto", "gateway", "ist" + tag() + "-fw-02",
                    "0" + hex(6).replaceAll("[a-f]", "3"), "192.0.2." + (base + 2));
            Device asa = new Device(Ui2Rows.opaqueId("dev"), "cisco_asa", "gateway", "asa" + tag() + "-edge01",
                    "JMX" + hex(4).toUpperCase(Locale.ROOT), "192.0.2." + (base + 3));
            Device fgt = new Device(Ui2Rows.opaqueId("dev"), "fortinet", "gateway", "fgt" + tag() + "-edge01",
                    "FGVM" + hex(5).toUpperCase(Locale.ROOT), "192.0.2." + (base + 4));
            String principal = "adm" + tag() + ".ops";
            // A /30 block aligned on four, inside 198.51.100.0/24; the second block (another zone's destination) too.
            String block = "198.51.100." + (RANDOM.nextInt(30) * 4 + 4);
            String other = "198.51.100." + (RANDOM.nextInt(30) * 4 + 130);
            String blockTwo = "198.51.100." + (Integer.parseInt(block.substring(block.lastIndexOf('.') + 1)) + 2);
            Map<String, ValueClass> raw = new LinkedHashMap<>();
            Estate e = new Estate(panorama, a, b, asa, fgt, principal, "policy-" + UUID.randomUUID(),
                    "dg-" + tag() + "-branches", "dg-" + tag() + "-parent", block, other,
                    "zn-" + tag() + "-cardholder", "zn-" + tag() + "-corebank", "zn-" + tag() + "-guest",
                    "prof-" + tag() + "-strict", "prof-" + tag() + "-lenient", "lfp-" + tag() + "-siem",
                    "sch-" + tag() + "-freeze", "app-" + tag() + "-payroll",
                    "h-" + tag() + "-lowpair", "h-" + tag() + "-lowpair-copy", "h-" + tag() + "-highpair", "n-" + tag() + "-cardnet",
                    "h-" + tag() + "-dbsrv", "h-" + tag() + "-dbsrv-two", "n-" + tag() + "-vendornet",
                    "svc-" + tag() + "-https", "svc-" + tag() + "-alt", "chg-" + tag() + "-window",
                    "asahost-" + tag(), "outside-" + tag(), "obj-" + tag() + "-asahost", "acl-" + tag() + "-inbound",
                    "198.51.100." + (RANDOM.nextInt(20) + 230),
                    "fgthost-" + tag(), "port" + tag(), "obj-" + tag() + "-fgtsrc", "pol-" + tag() + "-fgtallow",
                    "198.51.100." + (RANDOM.nextInt(20) + 200), raw);
            for (Device d : List.of(panorama, a, b, asa, fgt)) {
                raw.put(d.hostname(), ValueClass.HOSTNAME);
                raw.put(d.serial(), ValueClass.SERIAL);
                raw.put(d.address(), ValueClass.ADDRESS);
            }
            raw.put(block, ValueClass.ADDRESS);
            raw.put(blockTwo, ValueClass.ADDRESS);
            raw.put(other, ValueClass.ADDRESS);
            raw.put(e.asaAddress(), ValueClass.ADDRESS);
            raw.put(e.fgtAddress(), ValueClass.ADDRESS);
            raw.put(principal, ValueClass.PRINCIPAL);
            raw.put(e.deviceGroup(), ValueClass.DEVICE_GROUP_NAME);
            raw.put(e.parentGroup(), ValueClass.DEVICE_GROUP_NAME);
            for (String zone : List.of(e.zoneA(), e.zoneB(), e.zoneC())) raw.put(zone, ValueClass.ZONE_NAME);
            for (String profile : List.of(e.profileGroup(), e.profileGroupOther(), e.logProfile())) raw.put(profile, ValueClass.PROFILE_NAME);
            for (String object : List.of(e.scheduleName(), e.applicationName(), e.lowName(), e.lowCopyName(), e.highName(),
                    e.netName(), e.hostZeroName(), e.hostTwoName(), e.otherName(), e.serviceOneName(), e.serviceTwoName())) {
                raw.put(object, ValueClass.OBJECT_NAME);
            }
            raw.put(e.commentToken(), ValueClass.COMMENT);
            for (String name : e.ruleNames()) raw.put(name, ValueClass.RULE_NAME);
            raw.put(e.asaPolicyHost(), ValueClass.HOSTNAME);
            raw.put(e.asaIf(), ValueClass.ZONE_NAME);
            raw.put(e.asaObject(), ValueClass.OBJECT_NAME);
            raw.put(e.asaAcl(), ValueClass.RULE_NAME);
            raw.put(e.fgtHost(), ValueClass.HOSTNAME);
            raw.put(e.fgtPort(), ValueClass.ZONE_NAME);
            raw.put(e.fgtObject(), ValueClass.OBJECT_NAME);
            raw.put(e.fgtRule(), ValueClass.RULE_NAME);
            return e;
        }

        /** Rule names are fixed per run: generated once, reused by the seed and the raw map. */
        List<String> ruleNames() {
            return RULES;
        }

        List<Device> devices() {
            return List.of(panorama, fwA, fwB, asa, fgt);
        }
    }

    /** Rule names of the Palo Alto package; one set per run (the estate record is built before the seed reads them). */
    private static final List<String> RULES = List.of("broad", "shadow", "conflict", "partial", "mergeA", "mergeB", "off", "app",
            "sched", "zero", "missing", "parent", "pBroad", "pAnchor", "pBlocked", "pSafeBroad", "pSafeSpec").stream()
            .map(n -> "rl-" + tag() + "-" + n).toList();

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
                            + "observed_hostname, observed_model, observed_software_version, recorded_identity_primary, "
                            + "recorded_identity_recorded_at, backup_target, discovery_match_key) "
                            + "values (?, ?, 'manual', true, 'ENROLLED', false, ?, ?, 'NONE', 'NONE', ?, 'synthetic-model', "
                            + "'11.1.0', ?, now(), true, ?)",
                            d.id(), d.vendor(), credential, d.role(), d.hostname(), d.serial(), d.vendor() + "|" + d.serial());
                    exec(c, "insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values (?, ?, 'ssh_exec', ?)",
                            Ui2Rows.opaqueId("ep"), d.id(), d.address());
                }
            });
            seedPanPolicy(c, e);
            seedAsaPolicy(c, e);
            seedFgtPolicy(c, e);
        }
    }

    private static PolicySnapshot.PolicyObject address(String id, String name, String value) {
        return new PolicySnapshot.PolicyObject(id, name, "address", List.of(), List.of("ip-netmask: " + value), "RESOLVED");
    }

    private static PolicySnapshot.PolicyObject service(String id, String name, int port) {
        return new PolicySnapshot.PolicyObject(id, name, "service", List.of(), List.of("protocol/tcp/port: " + port), "RESOLVED");
    }

    private static PolicySnapshot.Cell cell(String... ids) {
        return new PolicySnapshot.Cell(List.of(ids), false);
    }

    private static String last(String dotted) {
        return dotted.substring(dotted.lastIndexOf('.') + 1);
    }

    private static String prefix(String dotted) {
        return dotted.substring(0, dotted.lastIndexOf('.') + 1);
    }

    /** One counter per firewall target; a null count is a target that did not answer, never a zero. */
    private static PolicySnapshot.Rule counted(PolicySnapshot.Rule rule, Estate e, Long a, Long b) {
        List<PolicySnapshot.FirewallHits> members = new ArrayList<>();
        members.add(new PolicySnapshot.FirewallHits(e.fwA().id(), "vsys1", a, null, null, null, null, Instant.now().toString()));
        if (b != null) {
            members.add(new PolicySnapshot.FirewallHits(e.fwB().id(), "vsys1", b, null, null, null, null, Instant.now().toString()));
        }
        Long sum = b == null ? null : a + b;
        return rule.withHitCounts(new PolicySnapshot.HitCounts(sum, null, null, "device", Instant.now().toString(), null, members)
                .withLevel());
    }

    /** One enabled-or-not Palo Alto security rule: zones and the rest of the match in {@code extras}, a planted comment. */
    private static PolicySnapshot.Rule panRule(Estate e, String key, int number, int nameIndex, String from, String to, String src,
            String dst, String service, String application, Map<String, List<String>> more, boolean enabled, String action, String note) {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("from", List.of(from));
        extras.put("to", List.of(to));
        extras.putAll(more);
        return new PolicySnapshot.Rule("rule-" + key, UUID.randomUUID().toString(), number, e.ruleNames().get(nameIndex), enabled,
                cell(src), cell(dst), cell(service), cell(application), action, "start=no, end=yes",
                e.commentToken() + "-" + key + " " + note, extras);
    }

    /**
     * A Palo Alto device-group package (Panorama source, two firewall targets): planted names in the device group and its
     * parent, zones, rules, address, service, application and schedule objects, profile group, log-forwarding profile,
     * rule comments and the last modifier. The rules are laid out so that I1 (fully shadowed), I2 (conflicting shadow, the
     * duplicate address object pair), I4 (partly shadowed), I5 (adjacent mergeable pair), I7 (safe reorder), I8 (disabled),
     * I9 (ended schedule) and I10 exist, one rule's counter misses a target (I10 not evaluable by named reason) and I11 and
     * I12 are not evaluable because no object inventory is collected for Palo Alto.
     */
    private static void seedPanPolicy(Connection c, Estate e) throws Exception {
        String base = prefix(e.blockBase());
        int b0 = Integer.parseInt(last(e.blockBase()));
        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicySnapshot.PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("low", address("low", e.lowName(), e.blockBase() + "/31"));
        objects.put("lowCopy", address("lowCopy", e.lowCopyName(), e.blockBase() + "/31"));
        objects.put("high", address("high", e.highName(), base + (b0 + 2) + "/31"));
        objects.put("net", address("net", e.netName(), e.blockBase() + "/30"));
        objects.put("h0", address("h0", e.hostZeroName(), e.blockBase() + "/32"));
        objects.put("h2", address("h2", e.hostTwoName(), base + (b0 + 2) + "/32"));
        objects.put("other", address("other", e.otherName(), e.otherBase() + "/30"));
        objects.put("svc1", service("svc1", e.serviceOneName(), 443));
        objects.put("svc2", service("svc2", e.serviceTwoName(), 8443));
        String appDefault = PolicySnapshot.ref(e.panPolicyId(), "service", "application-default");
        objects.put(appDefault, new PolicySnapshot.PolicyObject(appDefault, "application-default", "service", List.of(), List.of(),
                "RESOLVED"));
        String app = PolicySnapshot.ref(e.panPolicyId(), "application", e.applicationName());
        objects.put(app, new PolicySnapshot.PolicyObject(app, e.applicationName(), "unresolved", List.of(), List.of(), "UNRESOLVED"));
        objects.put("sched", new PolicySnapshot.PolicyObject("sched", e.scheduleName(), "schedule", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", null, "2026-01-01T00:00", List.of(), "UTC", true)));

        Map<String, List<String>> profile = Map.of("profile-setting/group", List.of(e.profileGroup()), "log-setting", List.of(e.logProfile()),
                "last-modifier", List.of(e.principal()));
        String comment = "requested by " + e.principal() + " for " + e.fwA().hostname() + " (" + e.fwA().address() + ", "
                + e.fwA().serial() + ")";
        String zA = e.zoneA(), zB = e.zoneB(), zC = e.zoneC();
        List<PolicySnapshot.Rule> pre = new ArrayList<>();
        pre.add(counted(panRule(e, "broad", 1, 0, zA, zC, "low", "any", "svc1", "any", profile, true, "allow", comment), e, 40L, 60L));
        pre.add(counted(panRule(e, "shadow", 2, 1, zA, zC, "h0", "any", "svc1", "any", profile, true, "allow", "shadowed"), e, 12L, 9L));
        pre.add(counted(panRule(e, "conflict", 3, 2, zA, zC, "lowCopy", "any", "svc1", "any", profile, true, "deny", "duplicate object"), e, 3L, 4L));
        pre.add(counted(panRule(e, "partial", 4, 3, zA, zC, "net", "any", "svc1", "any", profile, true, "allow", "partly shadowed"), e, 7L, 7L));
        pre.add(counted(panRule(e, "mergeA", 5, 4, zB, zA, "h0", "any", "svc2", "any", profile, true, "allow", "merge a"), e, 20L, 21L));
        pre.add(counted(panRule(e, "mergeB", 6, 5, zB, zA, "h2", "any", "svc2", "any", profile, true, "allow", "merge b"), e, 22L, 23L));
        pre.add(counted(panRule(e, "off", 7, 6, zC, zB, "h2", "any", "svc1", "any", Map.of("last-modifier", List.of(e.principal())), false, "deny", "disabled"), e, 1L, 1L));
        pre.add(counted(panRule(e, "app", 8, 7, zC, zA, "other", "any", appDefault, app, profile, true, "allow", "application anchor"), e, 5L, 5L));
        Map<String, List<String>> scheduled = new LinkedHashMap<>(profile);
        scheduled.put("schedule", List.of("sched"));
        pre.add(counted(panRule(e, "sched", 9, 8, zC, zB, "net", "other", "svc2", "any", scheduled, true, "allow", "ended schedule"), e, 8L, 8L));
        pre.add(counted(panRule(e, "zero", 10, 9, zC, zB, "other", "other", "svc2", "any", profile, true, "allow", "never hit"), e, 0L, 0L));
        // One target did not answer: the counter has a null sum, which is a named not-evaluable reason, never a zero.
        pre.add(counted(panRule(e, "missing", 11, 10, zB, zB, "h0", "other", "svc2", "any", profile, true, "allow", "one target missing"), e, 0L, null));
        List<PolicySnapshot.Rule> parent = List.of(counted(panRule(e, "parent", 1, 11, zA, zB, "other", "any", "svc1", "any", profile, true,
                "allow", "inherited from the parent group"), e, 2L, 2L));
        Map<String, List<String>> alpha = Map.of("profile-setting/group", List.of(e.profileGroup()), "last-modifier", List.of(e.principal()));
        List<PolicySnapshot.Rule> post = new ArrayList<>();
        post.add(counted(panRule(e, "pBroad", 1, 12, zC, zB, "low", "other", "svc2", "any", Map.of(), true, "allow", "post broad"), e, 6L, 6L));
        post.add(counted(panRule(e, "pAnchor", 2, 13, zC, zB, "h0", "other", appDefault, "any", Map.of(), true, "allow", "post anchor"), e, 6L, 6L));
        post.add(counted(panRule(e, "pBlocked", 3, 14, zC, zB, "net", "other", "svc2", "any", Map.of(), true, "allow", "post blocked"), e, 6L, 6L));
        post.add(counted(panRule(e, "pSafeBroad", 4, 15, zB, zC, "low", "other", "svc2", "any", alpha, true, "allow", "safe broad"), e, 6L, 6L));
        post.add(counted(panRule(e, "pSafeSpec", 5, 16, zB, zC, "net", "other", "svc2", "any", alpha, true, "allow", "safe spec"), e, 6L, 6L));

        var metadata = new PolicySnapshot.Metadata(e.panPolicyId(), e.panorama().id(), e.panorama().hostname(), "PAN",
                "dg-" + UUID.randomUUID(), e.deviceGroup(), e.deviceGroup(), Instant.now().toString(), null,
                List.of(new PolicySnapshot.Target(e.fwA().id(), e.fwA().hostname(), "vsys1", "IN_SYNC"),
                        new PolicySnapshot.Target(e.fwB().id(), e.fwB().hostname(), "vsys1", "IN_SYNC")));
        var snapshot = new PolicySnapshot(metadata, List.of(
                new PolicySnapshot.Section(PolicySnapshot.ref(e.panPolicyId(), e.parentGroup(), "pre-rulebase"), "Pre rules", e.parentGroup(), null, parent),
                new PolicySnapshot.Section(PolicySnapshot.ref(e.panPolicyId(), e.deviceGroup(), "pre-rulebase"), "Pre rules", e.deviceGroup(), null, pre),
                new PolicySnapshot.Section(PolicySnapshot.ref(e.panPolicyId(), e.deviceGroup(), "post-rulebase"), "Post rules", e.deviceGroup(), null, post)),
                objects);
        String stored = JSON.writeValueAsString(snapshot);
        audited(c, e.principal(), Ui2Rows.ACTION, () -> exec(c,
                "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, now(), ?::jsonb, ?::jsonb)",
                e.panPolicyId(), JSON.writeValueAsString(metadata), stored));
        ids.put("panStoredText", stored);
    }

    /** A Cisco ASA local snapshot (mapped like the neighbouring sweeps): its insights answer is unsupported. */
    private static void seedAsaPolicy(Connection c, Estate e) throws Exception {
        String config = "ASA Version 9.18(4)22\n"
                + "hostname " + e.asaPolicyHost() + "\n"
                + "interface GigabitEthernet0/0\n"
                + " nameif " + e.asaIf() + "\n"
                + " security-level 0\n"
                + "object network " + e.asaObject() + "\n"
                + " host " + e.asaAddress() + "\n"
                + "access-list " + e.asaAcl() + " remark approved by " + e.principal() + " for " + e.asaPolicyHost() + "\n"
                + "access-list " + e.asaAcl() + " extended permit tcp any object " + e.asaObject() + " eq 443 log\n"
                + "access-list " + e.asaAcl() + " extended permit tcp any object " + e.asaObject() + " eq 443 log\n"
                + "access-group " + e.asaAcl() + " in interface " + e.asaIf() + "\n";
        PolicySnapshot snapshot = AsaPolicyMapper.map(e.asa().id(), e.asa().hostname(), Instant.now().toString(), null,
                AsaConfigPolicyParser.parse(config));
        ids.put("asaPolicyId", snapshot.metadata().id());
        audited(c, e.principal(), Ui2Rows.ACTION, () -> exec(c,
                "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, now(), ?::jsonb, ?::jsonb)",
                snapshot.metadata().id(), JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot)));
    }

    /** A FortiGate local snapshot (mapped like the neighbouring sweeps): its insights answer is unsupported. */
    private static void seedFgtPolicy(Connection c, Estate e) throws Exception {
        String config = "#config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=0:user=admin\n"
                + "config system global\n"
                + "    set hostname \"" + e.fgtHost() + "\"\n"
                + "end\n"
                + "config system interface\n"
                + "    edit \"" + e.fgtPort() + "\"\n"
                + "        set vdom \"root\"\n"
                + "    next\n"
                + "end\n"
                + "config firewall address\n"
                + "    edit \"" + e.fgtObject() + "\"\n"
                + "        set subnet " + e.fgtAddress() + " 255.255.255.255\n"
                + "    next\n"
                + "end\n"
                + "config firewall service custom\n"
                + "    edit \"HTTPS\"\n"
                + "        set tcp-portrange 443\n"
                + "    next\n"
                + "end\n"
                + "config firewall policy\n"
                + "    edit 1\n"
                + "        set name \"" + e.fgtRule() + "\"\n"
                + "        set srcintf \"" + e.fgtPort() + "\"\n"
                + "        set dstintf \"" + e.fgtPort() + "\"\n"
                + "        set srcaddr \"" + e.fgtObject() + "\"\n"
                + "        set dstaddr \"" + e.fgtObject() + "\"\n"
                + "        set action accept\n"
                + "        set schedule \"always\"\n"
                + "        set service \"HTTPS\"\n"
                + "        set comments \"approved by " + e.principal() + " on " + e.fgtHost() + "\"\n"
                + "    next\n"
                + "end\n";
        PolicySnapshot mapped = FortiGatePolicyMapper.map(e.fgt().id(), e.fgt().hostname(), Instant.now().toString(), null,
                FortiGateConfigPolicyParser.parse(config)).get(0);
        ids.put("fgtPolicyId", mapped.metadata().id());
        audited(c, e.principal(), Ui2Rows.ACTION, () -> exec(c,
                "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, now(), ?::jsonb, ?::jsonb)",
                mapped.metadata().id(), JSON.writeValueAsString(mapped.metadata()), JSON.writeValueAsString(mapped)));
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
        if (cls == ValueClass.ADDRESS) {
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

    private static final Map<String, String> SESSIONS = new TreeMap<>();

    /** One session per account for the whole class (a second login of the same account is refused with 409). */
    private static synchronized String login(String username, String password) throws Exception {
        String cached = SESSIONS.get(username);
        if (cached != null) return cached;
        String session = loginFresh(username, password);
        SESSIONS.put(username, session);
        return session;
    }

    private static String loginFresh(String username, String password) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(REQUEST_TIMEOUT).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of("username", username, "password", password))))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "login " + (username.equals("aiview") ? "aiview" : "admin"));
        for (String cookie : response.headers().allValues("set-cookie")) {
            if (cookie.startsWith("ui2_session=")) {
                String value = cookie.substring("ui2_session=".length());
                int end = value.indexOf(';');
                return end < 0 ? value : value.substring(0, end);
            }
        }
        throw new IllegalStateException("no session cookie on the login");
    }

    // ------------------------------------------------------------------ the sweep

    private static String url(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static JsonNode tree(Resp response) throws Exception {
        return JSON.readTree(response.body());
    }

    /** One read of the Palo Alto package as one session: the pages, the filters and the details. */
    private record PanReads(Map<String, Resp> bodies, JsonNode firstPage, List<String> detailIds) {
    }

    /** The Palo Alto list (all pages), the type and grade filters and the detail of at most 40 insights, in one session. */
    private static PanReads readPan(String cookie, Estate e) throws Exception {
        String policy = "/api/v2/policy/policies/" + url(e.panPolicyId());
        Map<String, Resp> bodies = new LinkedHashMap<>();
        Resp first = get(policy + "/insights", cookie);
        assertEquals(200, first.status(), INSIGHTS);
        bodies.put(INSIGHTS + " page=0", first);
        JsonNode page0 = tree(first);
        int total = page0.path("total").asInt();
        int pageSize = Math.max(1, page0.path("pageSize").asInt(200));
        List<JsonNode> rows = new ArrayList<>();
        page0.path("insights").forEach(rows::add);
        for (int page = 1; (long) page * pageSize < total; page++) {
            Resp next = get(policy + "/insights?page=" + page, cookie);
            assertEquals(200, next.status(), INSIGHTS + " page=" + page);
            bodies.put(INSIGHTS + " page=" + page, next);
            tree(next).path("insights").forEach(rows::add);
        }
        assertEquals(total, rows.size(), "every page of the list was read");

        // Filters: by every type and grade that the overview counts, so a filter that returns nothing is still a 200.
        Set<String> types = new TreeSet<>();
        page0.path("byType").fieldNames().forEachRemaining(types::add);
        Set<String> grades = new TreeSet<>();
        page0.path("byGrade").fieldNames().forEachRemaining(grades::add);
        for (String type : types) {
            Resp r = get(policy + "/insights?type=" + url(type), cookie);
            assertEquals(200, r.status(), INSIGHTS + " type=" + type);
            bodies.put(INSIGHTS + " type=" + type, r);
        }
        for (String grade : grades) {
            Resp r = get(policy + "/insights?grade=" + url(grade), cookie);
            assertEquals(200, r.status(), INSIGHTS + " grade=" + grade);
            bodies.put(INSIGHTS + " grade=" + grade, r);
        }

        // Details: one insight of every type first, then the rest in list order, at most DETAIL_LIMIT.
        Set<String> chosen = new LinkedHashSet<>();
        Set<String> seenTypes = new LinkedHashSet<>();
        for (JsonNode row : rows) {
            if (seenTypes.add(row.path("insightType").asText()) && chosen.size() < DETAIL_LIMIT) chosen.add(row.path("insightId").asText());
        }
        for (JsonNode row : rows) {
            if (chosen.size() >= DETAIL_LIMIT) break;
            chosen.add(row.path("insightId").asText());
        }
        for (String insightId : chosen) {
            assertTrue(insightId.matches("[0-9a-f-]{36}"), "an insight id the detail route accepts");
            Resp r = get(policy + "/insight?insightId=" + url(insightId), cookie);
            assertEquals(200, r.status(), INSIGHT + " " + insightId);
            bodies.put(INSIGHT + " " + insightId, r);
        }
        return new PanReads(bodies, page0, List.copyOf(chosen));
    }

    /** The route a labelled body belongs to (the label is the route plus a filter or an id). */
    private static String routeOf(String label) {
        return label.startsWith(INSIGHT + " ") ? INSIGHT : label.startsWith(INSIGHTS_ASA) ? INSIGHTS_ASA
                : label.startsWith(INSIGHTS_FGT) ? INSIGHTS_FGT : INSIGHTS;
    }

    @Test
    void noPlantedRawValueSurvivesInThePaloAltoInsightsListAndDetail() throws Exception {
        Estate e = estate;
        String aiview = login("aiview", "aiview");

        // The routes exist in the shared aiview enumeration under these templates (guards drift of the table above).
        Set<String> enumerated = new TreeSet<>();
        for (var ep : AiviewReachableRoutes.all()) {
            if (ep.method().equals("GET")) enumerated.add("GET " + ep.pathTemplate());
        }
        assertTrue(enumerated.contains(INSIGHTS), "route is enumerated: " + INSIGHTS);
        assertTrue(enumerated.contains(INSIGHT), "route is enumerated: " + INSIGHT);

        PanReads pan = readPan(aiview, e);
        JsonNode overview = pan.firstPage();
        assertTrue(overview.path("supported").asBoolean(), "a Palo Alto package is supported");
        assertEquals("PAN", overview.path("vendor").asText());
        assertTrue(overview.path("total").asInt() > 0 && overview.path("insights").size() > 0, "insight list is non-empty");
        assertTrue(overview.path("counts").size() > 0 && overview.path("counts").path("rules").asInt() > 0, "package counts are present");
        assertTrue(overview.path("byType").size() > 0 && overview.path("byGrade").size() > 0, "per-type and per-grade counts are present");
        for (String type : List.of("I1", "I2", "I4", "I5", "I7", "I8", "I9", "I10")) {
            assertTrue(overview.path("byType").has(type), "the seeded package yields insight type " + type + " (found " + overview.path("byType") + ")");
        }
        Map<String, String> reasons = new TreeMap<>();
        Set<String> notEvaluableTypes = new TreeSet<>();
        for (JsonNode row : overview.path("notEvaluable")) {
            assertEquals("NOT_EVALUABLE", row.path("evidenceGrade").asText());
            String type = row.path("insightType").asText();
            notEvaluableTypes.add(type);
            assertTrue(row.path("evidence").size() > 0 && !row.path("evidence").get(0).asText().isBlank(), "a reason names " + type);
            reasons.merge(type, row.path("evidence").get(0).asText(), (x, y) -> x + "|" + y);
        }
        assertTrue(notEvaluableTypes.contains("I11") && notEvaluableTypes.contains("I12"), "I11 and I12 are named not evaluable: " + notEvaluableTypes);
        assertTrue(reasons.getOrDefault("I10", "").contains("Hit counts are missing for a target"),
                "the rule whose counter misses a target is a named reason: " + notEvaluableTypes);
        assertFalse(pan.detailIds().isEmpty());
        for (var entry : pan.bodies().entrySet()) {
            if (!entry.getKey().startsWith(INSIGHT + " ")) continue;
            JsonNode detail = tree(entry.getValue());
            assertFalse(detail.path("insight").isMissingNode() || detail.path("insight").isEmpty(), "insight detail is non-empty");
            assertTrue(detail.path("rules").size() > 0, "insight detail names rules");
        }

        // ASA and FortiGate: the unsupported answer carries no insight list and no planted value.
        Map<String, Resp> bodies = new LinkedHashMap<>(pan.bodies());
        for (String[] unsupported : new String[][] {{INSIGHTS_ASA, ids.get("asaPolicyId")}, {INSIGHTS_FGT, ids.get("fgtPolicyId")}}) {
            Resp r = get("/api/v2/policy/policies/" + url(unsupported[1]) + "/insights", aiview);
            assertEquals(200, r.status(), unsupported[0]);
            JsonNode body = tree(r);
            assertFalse(body.path("supported").asBoolean(), unsupported[0] + " is not supported");
            assertFalse(body.has("insights"), unsupported[0] + " carries no insight list");
            assertFalse(body.has("notEvaluable"), unsupported[0] + " carries no not-evaluable list");
            bodies.put(unsupported[0] + " page=0", r);
        }

        Map<String, Map<ValueClass, Integer>> leaks = new TreeMap<>();
        Map<String, Integer> calls = new TreeMap<>();
        List<String> report = new ArrayList<>();
        int total = 0;
        for (var entry : bodies.entrySet()) {
            String route = routeOf(entry.getKey());
            calls.merge(route, 1, Integer::sum);
            Map<ValueClass, Integer> found = count(entry.getValue().body(), e.raw());
            for (var f : found.entrySet()) leaks.computeIfAbsent(route, k -> new TreeMap<>()).merge(f.getKey(), f.getValue(), Integer::sum);
            total += found.values().stream().mapToInt(Integer::intValue).sum();
            if (!found.isEmpty()) {
                report.add(String.format(Locale.ROOT, "AIVIEW_PAN_INSIGHTS %3d %-70s raw=%s", entry.getValue().status(), route, found));
                locate(tree(entry.getValue()), "$", e.raw()).forEach(where -> report.add("AIVIEW_PAN_INSIGHTS_FIELD " + route + " " + where));
            }
        }
        report.forEach(System.out::println);
        System.out.println("AIVIEW_PAN_INSIGHTS_SUMMARY routes=" + calls.size() + " calls=" + bodies.size() + " " + calls
                + " planted_values=" + e.raw().size() + " classes=" + EnumSet.allOf(ValueClass.class).size()
                + " insights=" + overview.path("total").asInt() + " details=" + pan.detailIds().size()
                + " types=" + overview.path("byType") + " surviving_raw_occurrences=" + total);

        assertEquals(KNOWN_LEAKS, leaks,
                "planted raw value counts surviving in aiview GET bodies per (route, value class); KNOWN_LEAKS must match exactly");
    }

    /**
     * Non-vacuity: the same seed read as a {@code security_admin} (the raw view) carries planted values of every class the
     * routes can carry, and the aiview bodies of the same reads differ from them. A class the routes do not carry in the
     * raw view is checked against the stored snapshot text instead and reported.
     */
    @Test
    void theSameSeedIsVisibleRawToAnAdministratorSoTheZeroIsNotVacuous() throws Exception {
        Estate e = estate;
        String admin = login(adminUsername, new String(adminPassword));
        String aiview = login("aiview", "aiview");
        PanReads rawReads = readPan(admin, e);
        PanReads maskedReads = readPan(aiview, e);
        Map<ValueClass, Integer> raw = new TreeMap<>();
        for (Resp r : rawReads.bodies().values()) count(r.body(), e.raw()).forEach((cls, n) -> raw.merge(cls, n, Integer::sum));
        Map<ValueClass, Integer> masked = new TreeMap<>();
        for (Resp r : maskedReads.bodies().values()) count(r.body(), e.raw()).forEach((cls, n) -> masked.merge(cls, n, Integer::sum));
        String stored = ids.get("panStoredText");
        Set<ValueClass> storedOnly = new TreeSet<>();
        for (ValueClass cls : ValueClass.values()) {
            if (raw.getOrDefault(cls, 0) > 0) continue;
            // Not carried by any Palo Alto insight route in the raw view: it must at least be in the stored snapshot.
            Map<String, ValueClass> ofClass = new LinkedHashMap<>();
            e.raw().forEach((value, c) -> { if (c == cls) ofClass.put(value, c); });
            assertTrue(count(stored, ofClass).getOrDefault(cls, 0) > 0 || cls == ValueClass.HOSTNAME || cls == ValueClass.SERIAL
                    || cls == ValueClass.ADDRESS, "class " + cls + " is neither in a raw body nor in the stored snapshot");
            storedOnly.add(cls);
        }
        System.out.println("AIVIEW_PAN_INSIGHTS_NONVACUITY raw=" + raw + " aiview=" + masked + " stored_only_or_not_carried=" + storedOnly);
        assertTrue(raw.values().stream().mapToInt(Integer::intValue).sum() > 0, "the raw view carries planted values");
        // The device group and its parent name a section source and the package: no insight route returns either (the
        // fallback above proves them in the stored snapshot), so that class is the one the zero rests on by absence.
        for (ValueClass cls : List.of(ValueClass.RULE_NAME, ValueClass.OBJECT_NAME, ValueClass.ZONE_NAME,
                ValueClass.PROFILE_NAME, ValueClass.COMMENT, ValueClass.PRINCIPAL)) {
            assertTrue(raw.getOrDefault(cls, 0) > 0, "the raw view carries the class " + cls);
        }
        assertEquals(Map.of(), masked, "aiview reads of the same seed carry no planted value");
        assertEquals(rawReads.detailIds(), maskedReads.detailIds(), "both sessions read the same insights");
        assertNotEquals(rawReads.bodies().get(INSIGHTS + " page=0").body(), maskedReads.bodies().get(INSIGHTS + " page=0").body(),
                "the aiview list is a masked projection of the raw list");
    }

    /** The counter itself: an address is not matched as the prefix of a longer address, names match case-insensitively. */
    @Test
    void theCounterSeesSpellingsAndNoPrefixMatch() {
        Map<String, ValueClass> raw = Map.of("192.0.2.15", ValueClass.ADDRESS, "zn-x0a0b0c-core", ValueClass.ZONE_NAME);
        assertEquals(Map.of(ValueClass.ADDRESS, 2), count("[\"192.0.2.15\",\"192-0-2-15\",\"192.0.2.150\"]", raw));
        assertEquals(Map.of(ValueClass.ZONE_NAME, 1), count("zone ZN-X0A0B0C-CORE", raw));
        assertEquals(Map.of(), count("{\"zone\":\"zone-04\"}", raw));
    }
}
