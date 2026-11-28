package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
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
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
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
import java.util.zip.Inflater;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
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
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.AiviewReachableRoutes;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneBlock;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent;

/**
 * Sweep of backlog {@code aiview_masking_leak_audit} (AGENTS.md "Mandatory AIView inspection &amp; post-parsing masking
 * law"; {@code docs/design/PO_DECISION_RECORD_2026_11_23_P1_MIDDAY_ANSWERS.md} section 3(b)) for two Zone Matrix
 * surfaces the earlier sweeps never filled: the stored zone definition gaps (V276, column
 * {@code zone_matrix_run.zone_definition_gaps}: rule name, section name, unassigned private ranges, rule id) and the
 * ZM-01 evidence report (ZONE_MATRIX_CONTRACT.md, FROZEN, sections 3.4, 7.3, 8.2 to 8.4; ZM-31, ZM-33, ZM-38) over HTTP,
 * under a real {@code aiview} ({@code role:replay_viewer}) session.
 *
 * <p>One COMPLETE run is seeded with a non-empty {@code zone_definition_gaps} whose rule name, section name and ranges are
 * planted canaries, next to a policy (name, source name, rule, section), an ACTIVE matrix version (zone names, blocks,
 * a cell whose rationale and reference name the publisher) and findings with witness ranges. Every canary is generated
 * at runtime; assertions and diagnostic lines report route, status and value-class counts only, never a value.</p>
 *
 * <h2>Ledger</h2>
 * <table>
 *   <caption>Routes and their outcome for aiview</caption>
 *   <tr><th>Route</th><th>Outcome</th></tr>
 *   <tr><td>GET /api/v2/reports/catalogue, /runs, /runs/{id}, /runs/{id}/download (CSV, PDF)</td><td>COVERED, 200, masked</td></tr>
 *   <tr><td>POST /api/v2/reports/preview, /runs (ZM-01, MASKED, CSV and PDF)</td><td>COVERED, preview 200 and run 202, masked</td></tr>
 *   <tr><td>POST /api/v2/reports/preview, /runs with {@code include_blocks_appendix}</td><td>COVERED, refused 403 BLOCKS_NOT_PERMITTED (ZM-38)</td></tr>
 *   <tr><td>POST /api/v2/reports/preview, /runs with projection RAW</td><td>COVERED, refused 403 RAW_VIEW_REFUSED (ZM-31)</td></tr>
 *   <tr><td>GET /api/v2/reports/runs/{id} and /download of a RAW run</td><td>COVERED, refused (403 or 404)</td></tr>
 *   <tr><td>GET /api/v2/zone-matrix/summary (coverage, findings, zone_definition_gaps; every filter)</td><td>COVERED, 200, masked</td></tr>
 *   <tr><td>GET /api/v2/zone-matrix/policies, /versions, /versions/{id} (also with blocks)</td><td>COVERED, 200, masked</td></tr>
 *   <tr><td>POST /api/v2/zone-matrix/evaluate (gap rows of a live evaluation)</td><td>NOT COVERED: refused 403 by design
 *       ({@code zone_matrix_evaluate} is not held by aiview, ZM-33); the refusal is asserted</td></tr>
 *   <tr><td>POST /api/v2/zone-matrix/runs</td><td>NOT COVERED: refused 403 by design (ZM-33); the refusal is asserted</td></tr>
 *   <tr><td>GET /api/v2/zone-matrix/findings/{id}/witness</td><td>NOT COVERED: refused 403 by design (ZM-31); the refusal is asserted</td></tr>
 * </table>
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AiviewZoneMatrixEvidenceReportSweepTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Class of a planted raw value; the only thing about a value this test ever reports. */
    enum ValueClass {
        ZONE_NAME,
        POLICY_NAME,
        SOURCE_NAME,
        RULE_NAME,
        SECTION_NAME,
        PRINCIPAL,
        REFERENCE_TEXT,
        ADDRESS
    }

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static int port;
    private static Path work;
    private static FileArtefactStore store;
    private static Planted planted;
    private static final Map<String, String> ids = new TreeMap<>();
    private static String adminUsername;
    private static char[] adminPassword;

    /** Everything planted, built at runtime. */
    record Planted(String sourceId, String sourceName, String policyId, String policyName, String domainId,
            String ruleId, String ruleName, String sectionName, String gapRuleId, String gapRuleName,
            String gapSectionName, String principal, String reference, String rationale, String zoneNameA,
            String zoneNameB, String zoneV4A, String zoneV4B, String zoneV6A, String zoneV6B, String gapRangeV4,
            String gapRangeV6, String witnessSourceRange, String witnessDestinationRange, String natAddress,
            Map<String, ValueClass> raw) {

        static Planted generate() {
            String tag = tag();
            int base = 16 + 4 * RANDOM.nextInt(40);
            String zoneV4A = "192.0.2." + base;
            String zoneV4B = "198.51.100." + base;
            String zoneV6A = "2001:db8:" + Integer.toHexString(0x1000 + RANDOM.nextInt(0xefff)) + "::";
            String zoneV6B = "2001:db8:" + Integer.toHexString(0x1000 + RANDOM.nextInt(0xefff)) + "::";
            // A gap lists private ranges that no zone owns (RFC 1918 / ULA); the shape is the one the evaluator stores.
            String gapV4 = "10." + (100 + RANDOM.nextInt(100)) + "." + RANDOM.nextInt(250) + ".0";
            String gapV6 = "fd" + HexFormat.of().formatHex(new byte[] {(byte) RANDOM.nextInt(256)}) + ":"
                    + Integer.toHexString(0x1000 + RANDOM.nextInt(0xefff)) + "::";
            String witnessSource = "192.0.2." + (base + 1);
            String witnessDestination = "198.51.100." + (base + 1);
            String nat = "203.0.113." + (10 + RANDOM.nextInt(200));

            Planted p = new Planted(
                    "src-" + tag + "-smc", "smc-" + tag + "-core", "policy-" + UUID.randomUUID(), "pkg-" + tag + "-settlement",
                    "domain-" + UUID.randomUUID(), "rule-" + UUID.randomUUID(), "allow-" + tag + "-ledger",
                    "sec-" + tag + "-treasury", "rule-" + UUID.randomUUID(), "gaprule-" + tag + "-clearing",
                    "gapsec-" + tag + "-payments", "adm" + tag + ".publisher", "REG-" + tag + "-clause-7",
                    "approved by cab-" + tag + " for the card network", "zn-" + tag + "-database", "zn-" + tag + "-application",
                    zoneV4A, zoneV4B, zoneV6A, zoneV6B, gapV4, gapV6, witnessSource, witnessDestination, nat, null);
            Map<String, ValueClass> raw = new LinkedHashMap<>();
            raw.put(p.sourceName(), ValueClass.SOURCE_NAME);
            raw.put(p.policyName(), ValueClass.POLICY_NAME);
            raw.put(p.ruleName(), ValueClass.RULE_NAME);
            raw.put(p.gapRuleName(), ValueClass.RULE_NAME);
            raw.put(p.sectionName(), ValueClass.SECTION_NAME);
            raw.put(p.gapSectionName(), ValueClass.SECTION_NAME);
            raw.put(p.principal(), ValueClass.PRINCIPAL);
            raw.put(p.reference(), ValueClass.REFERENCE_TEXT);
            raw.put(p.rationale(), ValueClass.REFERENCE_TEXT);
            raw.put(p.zoneNameA(), ValueClass.ZONE_NAME);
            raw.put(p.zoneNameB(), ValueClass.ZONE_NAME);
            for (String a : List.of(zoneV4A, zoneV4B, zoneV6A, zoneV6B, gapV4, gapV6, witnessSource, witnessDestination, nat)) {
                raw.put(a, ValueClass.ADDRESS);
            }
            return new Planted(p.sourceId(), p.sourceName(), p.policyId(), p.policyName(), p.domainId(), p.ruleId(),
                    p.ruleName(), p.sectionName(), p.gapRuleId(), p.gapRuleName(), p.gapSectionName(), p.principal(),
                    p.reference(), p.rationale(), p.zoneNameA(), p.zoneNameB(), p.zoneV4A(), p.zoneV4B(), p.zoneV6A(),
                    p.zoneV6B(), p.gapRangeV4(), p.gapRangeV6(), p.witnessSourceRange(), p.witnessDestinationRange(),
                    p.natAddress(), Map.copyOf(raw));
        }
    }

    private static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    private static String tag() {
        return "x" + hex(4);
    }

    // ------------------------------------------------------------------ boot and seed

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("aiview_zm01_sweep");
        work = Files.createTempDirectory("ui2-aiview-zm01-sweep-");
        byte[] storeKey = new byte[32];
        RANDOM.nextBytes(storeKey);
        Path storeRoot = Files.createDirectory(work.resolve("artefacts"));
        store = new FileArtefactStore(storeRoot,
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(storeKey)));
        planted = Planted.generate();
        seed(planted);
        context = new SpringApplicationBuilder(Ui2Application.class)
                .initializers(ctx -> ctx.addBeanFactoryPostProcessor(
                        AiviewZoneMatrixEvidenceReportSweepTest::useTestArtefactStore))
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

    private static void useTestArtefactStore(ConfigurableListableBeanFactory beanFactory) {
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

    /** A security_admin account for the non-vacuity reads (RAW report, names, witness, blocks appendix). */
    private static void seedAdminAccount() {
        adminUsername = "secadmin-" + tag();
        adminPassword = ("pw-" + hex(12) + "-Aa1!").toCharArray();
        FirstBootIdentityRoleBindingSeeder seeder = context.getBean(FirstBootIdentityRoleBindingSeeder.class);
        seeder.seed(List.of(new FirstBootIdentityRoleBindingSeeder.IdentitySpec(adminUsername, adminPassword.clone(),
                List.of(RoleToken.VIEWER, RoleToken.SECURITY_ADMIN))));
    }

    private static void seed(Planted p) throws Exception {
        try (Connection c = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(c);
            String managementDevice = Ui2Rows.opaqueId("dev");
            String objectId = "obj-" + UUID.randomUUID();
            c.setAutoCommit(false);
            try {
                Ui2Rows.setAuditContext(c, Ui2Rows.ACTOR, Ui2Rows.ACTION);
                exec(c, "insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, "
                        + "disabled, credential_reference_id, role, identity_mismatch_state, peer_follow_outcome, "
                        + "observed_hostname, observed_model, observed_software_version, recorded_identity_primary, "
                        + "recorded_identity_recorded_at, backup_target, discovery_match_key) values (?, 'check_point', "
                        + "'manual', true, 'ENROLLED', false, ?, 'management_server', 'NONE', 'NONE', ?, 'synthetic-model', "
                        + "'R81.20', ?, now(), true, ?)",
                        managementDevice, credential, p.sourceName(), "CP" + hex(5).toUpperCase(Locale.ROOT),
                        "check_point|" + hex(5));
                seedPolicy(c, p, managementDevice, objectId);
                seedMatrix(c, p);
                c.commit();
            } catch (Exception failure) {
                c.rollback();
                throw failure;
            } finally {
                c.setAutoCommit(true);
            }
            seedRun(c, p);
        }
    }

    /** The policy the runs refer to: a package with one section, one rule, one object. */
    private static void seedPolicy(Connection c, Planted p, String sourceId, String objectId) throws Exception {
        var object = new PolicySnapshot.PolicyObject(objectId, "obj-" + tag(), "host", List.of(),
                List.of(p.witnessSourceRange()), "RESOLVED");
        var rule = new PolicySnapshot.Rule(p.ruleId(), UUID.randomUUID().toString(), 1, p.ruleName(), true,
                new PolicySnapshot.Cell(List.of(objectId), false), new PolicySnapshot.Cell(List.of(objectId), false),
                new PolicySnapshot.Cell(List.of(), false), new PolicySnapshot.Cell(List.of(), false), "Accept", "Log",
                "requested by " + p.principal(), Map.of("last-modifier", List.of(p.principal())));
        var metadata = new PolicySnapshot.Metadata(p.policyId(), sourceId, p.sourceName(), "CP", p.domainId(), "SMC User",
                p.policyName(), "2026-11-20T10:00:00Z", null, List.of());
        var snapshot = new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", p.sectionName(), "Network", null, List.of(rule))),
                Map.of(objectId, object), List.of());
        exec(c, "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) "
                + "values (?, '2026-11-20T10:00:00Z'::timestamptz, ?::jsonb, ?::jsonb)",
                p.policyId(), JSON.writeValueAsString(metadata), JSON.writeValueAsString(snapshot));
    }

    /** One ACTIVE matrix version: two zones with raw names and blocks, one cell naming the publisher in its text. */
    private static void seedMatrix(Connection c, Planted p) throws Exception {
        String zoneA = UUID.randomUUID().toString();
        String zoneB = UUID.randomUUID().toString();
        var zones = List.of(
                new ZoneMatrixContent.Zone(zoneA, p.zoneNameA(), "owned by " + p.principal(), "DATABASE",
                        List.of(ZoneBlock.parse(p.zoneV4A() + "/30"), ZoneBlock.parse(p.zoneV6A() + "/64"))),
                new ZoneMatrixContent.Zone(zoneB, p.zoneNameB(), "owned by " + p.principal(), "APPLICATION",
                        List.of(ZoneBlock.parse(p.zoneV4B() + "/30"), ZoneBlock.parse(p.zoneV6B() + "/64"))));
        var cell = new ZoneMatrixContent.Cell(zoneB, zoneA, "DENY_ALL", List.of(), "HIGH", p.rationale(), p.reference(),
                "CONFIRMED", p.principal(), "2026-11-20T10:00:00Z");
        var active = new ZoneMatrixContent(zones, ZoneMatrixContent.Matrix.initial().withCells(List.of(cell)));
        active.validate();
        String activeId = UUID.randomUUID().toString();
        exec(c, "insert into zone_matrix_version(version_id, number, state, revision, content, content_sha256, "
                + "created_by, updated_by, published_by, published_at) values (?, 1, 'ACTIVE', 2, ?, ?, ?, ?, ?, now())",
                activeId, active.canonicalJson(), active.sha256(), p.principal(), p.principal(), p.principal());
        exec(c, "insert into zone_matrix_revision(version_id, revision, actor, change_kind, zone_id, content_sha256, "
                + "content, rationale) values (?, 1, ?, 'ZONE_CREATE', ?, ?, ?, ?)",
                activeId, p.principal(), zoneA, active.sha256(), active.canonicalJson(), p.rationale());
        exec(c, "insert into zone_matrix_revision(version_id, revision, actor, change_kind, content_sha256, content, "
                + "rationale) values (?, 2, ?, 'PUBLISH', ?, ?, ?)",
                activeId, p.principal(), active.sha256(), active.canonicalJson(), p.reference());
        ids.put("versionId", activeId);
        ids.put("versionSha", active.sha256());
        ids.put("zoneA", zoneA);
        ids.put("zoneB", zoneB);
    }

    /**
     * One COMPLETE run of the policy on the ACTIVE version with a non-empty {@code zone_definition_gaps}: one gap row
     * (rule name, section name and ranges are planted) and one without a name (an UNKNOWN label must not leak either).
     * Findings are inserted while the run is RUNNING and the run is then completed, as the engine does (V267 guard).
     */
    private static void seedRun(Connection c, Planted p) throws Exception {
        String runId = UUID.randomUUID().toString();
        Instant started = Instant.now().truncatedTo(ChronoUnit.SECONDS).minusSeconds(120);
        Instant finished = started.plusSeconds(30);
        exec(c, "insert into zone_matrix_run(run_id, version_id, version_number, content_sha256, policy_source_id, "
                + "engine_version, state, started_at, snapshot_collected_at) values (?, ?, 1, ?, ?, 'synthetic-engine', "
                + "'RUNNING', ?, '2026-11-20T10:00:00Z'::timestamptz)",
                runId, ids.get("versionId"), ids.get("versionSha"), p.policyId(), at(started));
        Map<String, Object> witness = new LinkedHashMap<>();
        witness.put("source_range", p.witnessSourceRange() + "/30");
        witness.put("destination_range", p.witnessDestinationRange() + "/30");
        witness.put("service", "tcp/443");
        witness.put("sample_source_ip", 3221225984L + 17);
        witness.put("sample_destination_ip", 3405803776L + 65);
        Map<String, Object> cell = new LinkedHashMap<>();
        cell.put("source_zone", ids.get("zoneB"));
        cell.put("destination_zone", ids.get("zoneA"));
        cell.put("statement", "DENY_ALL");
        cell.put("severity", "HIGH");
        cell.put("not_allowed_services", List.of("tcp/443"));
        cell.put("nat_view", "translated to " + p.natAddress());
        cell.put("witness", witness);
        long findingId = insertFinding(c, runId, p, "uid-" + UUID.randomUUID(), p.ruleId(), 1, p.ruleName(), "section-1",
                p.sectionName(), "VIOLATION", null, "HIGH", List.of(ids.get("zoneB") + "->" + ids.get("zoneA")),
                List.of(cell), started);
        insertFinding(c, runId, p, "uid-" + UUID.randomUUID(), "rule-" + UUID.randomUUID(), 2, p.gapRuleName(), "section-2",
                p.gapSectionName(), "NOT_EVALUABLE", "inline layer cleanup not collected", null, List.of(), List.of(),
                started);
        List<Map<String, Object>> gaps = List.of(
                gap(p.gapRuleId(), 2, p.gapRuleName(), p.gapSectionName(),
                        List.of(p.gapRangeV4() + "/24", p.gapRangeV6() + "/48")),
                gap("rule-" + UUID.randomUUID(), 3, null, null, List.of(p.gapRangeV4().replace("10.", "10.1") + "/24")));
        exec(c, "update zone_matrix_run set state = 'COMPLETE', finished_at = ?, snapshot_rule_count = 3, vendor = 'CP', "
                + "evaluated = true, coverage = 'COMPLETE', coverage_items = '[]'::jsonb, collection_failures = 0, "
                + "count_violation = 1, count_compliant = 0, count_not_evaluable = 1, count_unknown = 0, "
                + "count_not_applicable = 0, count_findings = 2, duration_ms = 30000, zone_definition_gaps = ?::jsonb "
                + "where run_id = ?", at(finished), JSON.writeValueAsString(gaps), runId);
        ids.put("runId", runId);
        ids.put("findingId", Long.toString(findingId));
    }

    private static Map<String, Object> gap(String ruleId, Integer ruleNumber, String ruleName, String sectionName,
            List<String> ranges) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_id", ruleId);
        m.put("rule_number", ruleNumber);
        m.put("rule_name", ruleName);
        m.put("section_name", sectionName);
        m.put("unassigned_private_ranges", ranges);
        return m;
    }

    private static long insertFinding(Connection c, String runId, Planted p, String ruleUid, String ruleId, int ruleNumber,
            String ruleName, String sectionId, String sectionName, String outcome, String reason, String severity,
            List<String> pairs, List<Map<String, Object>> cells, Instant observed) throws Exception {
        try (PreparedStatement st = c.prepareStatement("insert into zone_matrix_finding(run_id, policy_source_id, rule_uid, "
                + "inline_parent_path, violated_pairs, rule_id, rule_number, rule_name, section_id, section_name, "
                + "target_device_ids, outcome, reason, highest_severity, flags, covering_rule_id, violated_cells, "
                + "undecided_parts, nat_view, first_observed_at, first_observed_any_version, last_observed_at) values "
                + "(?, ?, ?, '[]'::jsonb, ?::jsonb, ?, ?, ?, ?, ?, '[]'::jsonb, ?, ?, ?, '[]'::jsonb, null, ?::jsonb, "
                + "'[]'::jsonb, ?, ?, ?, ?) returning finding_id")) {
            int i = 1;
            st.setString(i++, runId);
            st.setString(i++, p.policyId());
            st.setString(i++, ruleUid);
            st.setString(i++, JSON.writeValueAsString(pairs));
            st.setString(i++, ruleId);
            st.setInt(i++, ruleNumber);
            st.setString(i++, ruleName);
            st.setString(i++, sectionId);
            st.setString(i++, sectionName);
            st.setString(i++, outcome);
            st.setString(i++, reason);
            st.setString(i++, severity);
            st.setString(i++, JSON.writeValueAsString(cells));
            st.setString(i++, cells.isEmpty() ? null : "translated by the gateway");
            st.setObject(i++, at(observed));
            st.setObject(i++, at(observed));
            st.setObject(i, at(observed));
            try (ResultSet rs = st.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    private static OffsetDateTime at(Instant instant) {
        return OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    private static void exec(Connection c, String sql, Object... args) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) st.setObject(i + 1, args[i]);
            st.executeUpdate();
        }
    }

    private static long queryLong(String sql, Object... args) throws SQLException {
        try (Connection c = fixture.migrateConnection(); PreparedStatement st = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) st.setObject(i + 1, args[i]);
            try (ResultSet rs = st.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    // ------------------------------------------------------------------ leak counting (counts only, never values)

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
                    if (i > 0) {
                        full.append(':');
                        unpadded.append(':');
                    }
                    full.append(String.format(Locale.ROOT, "%04x", group));
                    unpadded.append(Integer.toHexString(group));
                }
                spellings.add(full.toString());
                spellings.add(unpadded.toString());
            } catch (java.net.UnknownHostException e) {
                throw new IllegalStateException("seeded IPv6 literal did not parse", e);
            }
            for (String s : spellings) {
                out.add(Pattern.compile("(?<![0-9a-f:])" + Pattern.quote(s) + "(?![0-9a-f])", Pattern.CASE_INSENSITIVE));
            }
        } else if (cls == ValueClass.ADDRESS) {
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
            for (Pattern pat : forms(entry.getKey(), entry.getValue())) {
                Matcher m = pat.matcher(body);
                while (m.find()) n++;
            }
            if (n > 0) found.merge(entry.getValue(), n, Integer::sum);
        }
        return found;
    }

    // ------------------------------------------------------------------ HTTP helpers

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    /** Status, every header line, the raw bytes and the text; leak counting reads headers and body together. */
    record Resp(int status, String headers, String maskedHeader, byte[] bytes, String body) {
        String everything() {
            return headers + "\n" + body;
        }
    }

    private static Resp send(HttpRequest.Builder request) throws Exception {
        HttpResponse<byte[]> response = HTTP.send(request.timeout(Duration.ofSeconds(60)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        StringBuilder headers = new StringBuilder();
        response.headers().map().forEach((k, v) -> v.forEach(x -> headers.append(k).append(": ").append(x).append('\n')));
        return new Resp(response.statusCode(), headers.toString(),
                response.headers().firstValue("x-nexus-masked").orElse(""), response.body(),
                new String(response.body(), StandardCharsets.UTF_8));
    }

    private static Resp get(String target, String cookie) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + target))
                .header("Accept", "application/json, text/plain, */*").GET();
        if (cookie != null) request.header("Cookie", "ui2_session=" + cookie);
        return send(request);
    }

    private static Resp post(String target, Object jsonBody, String cookie, String csrf) throws Exception {
        String origin = "http://127.0.0.1:" + port;
        var request = HttpRequest.newBuilder(URI.create(origin + target))
                .header("Accept", "application/json, text/plain, */*")
                .header("Content-Type", "application/json")
                .header("Origin", origin)
                .header("X-CSRF-Token", csrf)
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(jsonBody), StandardCharsets.UTF_8));
        if (cookie != null) request.header("Cookie", "ui2_session=" + cookie);
        return send(request);
    }

    private static String aiviewSession;
    private static String adminSession;

    private static synchronized String loginAsAiview() throws Exception {
        if (aiviewSession == null) aiviewSession = login("aiview", "aiview");
        return aiviewSession;
    }

    private static synchronized String loginAsAdmin() throws Exception {
        if (adminSession == null) adminSession = login(adminUsername, new String(adminPassword));
        return adminSession;
    }

    private static String login(String username, String password) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        JSON.writeValueAsString(Map.of("username", username, "password", password))))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "login HTTP status");
        for (String cookie : response.headers().allValues("set-cookie")) {
            if (cookie.startsWith("ui2_session=")) {
                String value = cookie.substring("ui2_session=".length());
                int end = value.indexOf(';');
                return end < 0 ? value : value.substring(0, end);
            }
        }
        throw new IllegalStateException("no ui2_session cookie returned on login");
    }

    private static String csrfToken(String cookie) throws Exception {
        Resp status = get("/session/status", cookie);
        assertEquals(200, status.status(), "session status");
        String token = JSON.readTree(status.body()).path("csrf_token").asText("");
        assertFalse(token.isBlank(), "session status must carry csrf_token");
        return token;
    }

    // ------------------------------------------------------------------ report helpers

    private static Map<String, Object> reportBody(String projection, String format, Boolean appendix) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("template_id", "ZM-01");
        body.put("projection", projection);
        if (format != null) body.put("format", format);
        if (appendix != null) body.put("include_blocks_appendix", appendix);
        return body;
    }

    /** Submits a ZM-01 run, waits for it to finish and returns its detail JSON. */
    private static JsonNode generate(String cookie, String csrf, String projection, String format, Boolean appendix)
            throws Exception {
        Resp accepted = post("/api/v2/reports/runs", reportBody(projection, format, appendix), cookie, csrf);
        assertEquals(202, accepted.status(), "POST /api/v2/reports/runs " + projection + " " + format + " status");
        String runId = JSON.readTree(accepted.body()).path("run_id").asText();
        assertFalse(runId.isBlank(), "accepted run carries an id");
        for (int i = 0; i < 120; i++) {
            Resp detail = get("/api/v2/reports/runs/" + runId, cookie);
            assertEquals(200, detail.status(), "run detail status while waiting");
            JsonNode tree = JSON.readTree(detail.body());
            String state = tree.path("state").asText();
            if ("SUCCEEDED".equals(state)) return tree;
            assertTrue("QUEUED".equals(state) || "RUNNING".equals(state),
                    projection + " " + format + " ZM-01 run ended in state " + state + " code " + tree.path("error_code").asText());
            Thread.sleep(250);
        }
        throw new AssertionError("ZM-01 run did not finish");
    }

    private static String fileText(String format, byte[] bytes) {
        StringBuilder out = new StringBuilder(new String(bytes, StandardCharsets.ISO_8859_1));
        if ("CSV".equals(format)) {
            out.append('\n').append(new String(bytes, StandardCharsets.UTF_8));
        } else {
            String text = new String(bytes, StandardCharsets.ISO_8859_1);
            int from = 0;
            while ((from = text.indexOf("stream", from)) >= 0) {
                int start = from + "stream".length();
                if (start < text.length() && text.charAt(start) == '\r') start++;
                if (start < text.length() && text.charAt(start) == '\n') start++;
                int end = text.indexOf("endstream", start);
                if (end < 0) break;
                try {
                    Inflater inflater = new Inflater();
                    inflater.setInput(bytes, start, end - start);
                    ByteArrayOutputStream inflated = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    while (!inflater.finished() && !inflater.needsInput()) {
                        int n = inflater.inflate(buf);
                        if (n == 0 && inflater.needsDictionary()) break;
                        inflated.write(buf, 0, n);
                    }
                    inflater.end();
                    String s = new String(inflated.toByteArray(), StandardCharsets.ISO_8859_1);
                    out.append('\n').append(s).append('\n').append(pdfLiterals(s));
                } catch (java.util.zip.DataFormatException ignored) {
                    // the renderer writes uncompressed streams; the raw scan above already covers them
                }
                from = end + "endstream".length();
            }
            out.append('\n').append(pdfLiterals(text));
        }
        return out.toString();
    }

    /** Text of the parenthesised string literals of a PDF content stream, unescaped. */
    private static String pdfLiterals(String stream) {
        StringBuilder out = new StringBuilder();
        int depth = 0;
        boolean escaped = false;
        for (int i = 0; i < stream.length(); i++) {
            char ch = stream.charAt(i);
            if (depth == 0) {
                if (ch == '(') depth = 1;
            } else if (escaped) {
                out.append(ch);
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '(') {
                depth++;
                out.append(ch);
            } else if (ch == ')') {
                depth--;
                if (depth == 0) out.append(' ');
                else out.append(ch);
            } else {
                out.append(ch);
            }
        }
        return out.toString();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ Test 1: non-vacuity (the seed is visible raw)

    @Test
    @Order(1)
    void theSameSeedReadAsSecurityAdminShowsTheCanaries() throws Exception {
        String cookie = loginAsAdmin();
        String csrf = csrfToken(cookie);

        // The stored summary with names: gaps, findings, coverage.
        Resp summary = get("/api/v2/zone-matrix/summary", cookie);
        assertEquals(200, summary.status(), "security_admin summary status");
        Map<ValueClass, Integer> summarySeen = count(summary.everything(), planted.raw());
        assertTrue(summarySeen.containsKey(ValueClass.RULE_NAME), "raw summary shows rule names: " + summarySeen);
        assertTrue(summarySeen.containsKey(ValueClass.SECTION_NAME), "raw summary shows section names: " + summarySeen);
        JsonNode gaps = JSON.readTree(summary.body()).path("zone_definition_gaps");
        assertEquals(2, gaps.size(), "the seeded run stored two zone definition gaps");
        assertTrue(gaps.get(0).path("range_count").asInt() >= 1, "the first gap row counts its ranges");

        // The witness route (names, ranges): refused to aiview, served here.
        Resp witness = get("/api/v2/zone-matrix/findings/" + ids.get("findingId") + "/witness", cookie);
        assertEquals(200, witness.status(), "security_admin witness status");
        assertTrue(count(witness.everything(), planted.raw()).containsKey(ValueClass.ADDRESS),
                "the raw witness shows the planted ranges");

        // The RAW ZM-01 report with the blocks appendix, as CSV and PDF.
        for (String format : List.of("CSV", "PDF")) {
            JsonNode run = generate(cookie, csrf, "RAW", format, true);
            assertEquals("RAW", run.path("projection").asText());
            Resp file = get("/api/v2/reports/runs/" + run.path("run_id").asText() + "/download", cookie);
            assertEquals(200, file.status(), format + " raw download status");
            Map<ValueClass, Integer> seen = count(fileText(format, file.bytes()), planted.raw());
            for (ValueClass needed : List.of(ValueClass.ZONE_NAME, ValueClass.RULE_NAME, ValueClass.SECTION_NAME,
                    ValueClass.PRINCIPAL, ValueClass.ADDRESS)) {
                assertTrue(seen.containsKey(needed),
                        format + " RAW ZM-01 file must show " + needed + ", or the masked check proves nothing: " + seen);
            }
            if ("CSV".equals(format)) {
                ids.put("rawRunId", run.path("run_id").asText());
                // The blocks appendix of the RAW file carries the zone blocks; the stored gap ranges have no output path.
                assertTrue(count(file.body(), Map.of(planted.zoneV4A(), ValueClass.ADDRESS)).containsKey(ValueClass.ADDRESS),
                        "the RAW CSV blocks appendix carries a planted zone block");
                assertFalse(count(file.body(), Map.of(planted.gapRangeV4(), ValueClass.ADDRESS)).containsKey(ValueClass.ADDRESS),
                        "no ZM-01 report serves the stored gap ranges yet (the raw range audit step is not wired)");
            }
        }
        // Stored gap ranges are counted, never listed, on the summary route whoever asks.
        for (JsonNode gap : gaps) {
            assertTrue(gap.path("unassigned_private_ranges").isNull(), "the summary never lists the stored gap ranges");
        }
    }

    // ------------------------------------------------------------------ Test 2: aiview GET planes (b) and reports reads (a)

    @Test
    @Order(2)
    void aiviewZoneMatrixAndReportReadsCarryNoPlantedValue() throws Exception {
        String cookie = loginAsAiview();
        assertFalse(AiviewReachableRoutes.aiviewMayCall(ActionRegistry.REPORT_RAW_VIEW), "aiview never holds report_raw_view");
        assertFalse(AiviewReachableRoutes.aiviewMayCall(ActionRegistry.ZONE_MATRIX_ZONES_READ), "aiview never reads zone blocks");

        Map<String, String> targets = new LinkedHashMap<>();
        targets.put("GET /api/v2/zone-matrix/summary", "/api/v2/zone-matrix/summary");
        targets.put("GET /api/v2/zone-matrix/summary?policy_id", "/api/v2/zone-matrix/summary?policy_id=" + enc(planted.policyId()));
        for (String outcome : List.of("VIOLATION", "NOT_EVALUABLE", "UNKNOWN")) {
            targets.put("GET /api/v2/zone-matrix/summary?outcome=" + outcome, "/api/v2/zone-matrix/summary?outcome=" + outcome);
        }
        targets.put("GET /api/v2/zone-matrix/summary?limit=1", "/api/v2/zone-matrix/summary?limit=1");
        targets.put("GET /api/v2/zone-matrix/policies", "/api/v2/zone-matrix/policies");
        targets.put("GET /api/v2/zone-matrix/versions", "/api/v2/zone-matrix/versions");
        targets.put("GET /api/v2/zone-matrix/versions/{id}", "/api/v2/zone-matrix/versions/" + ids.get("versionId"));
        targets.put("GET /api/v2/zone-matrix/versions/{id}?includeBlocks=true",
                "/api/v2/zone-matrix/versions/" + ids.get("versionId") + "?includeBlocks=true");
        targets.put("GET /api/v2/zone-matrix/versions/{id}?blocks=1",
                "/api/v2/zone-matrix/versions/" + ids.get("versionId") + "?blocks=1");
        targets.put("GET /api/v2/zone-matrix/draft", "/api/v2/zone-matrix/draft");
        targets.put("GET /api/v2/zone-matrix/template", "/api/v2/zone-matrix/template");
        targets.put("GET /api/v2/reports/catalogue", "/api/v2/reports/catalogue");
        targets.put("GET /api/v2/reports/runs", "/api/v2/reports/runs");

        Map<String, Resp> responses = new LinkedHashMap<>();
        Map<String, Map<ValueClass, Integer>> leaks = new TreeMap<>();
        for (var entry : targets.entrySet()) {
            Resp resp = get(entry.getValue(), cookie);
            responses.put(entry.getKey(), resp);
            Map<ValueClass, Integer> found = count(resp.everything(), planted.raw());
            if (!found.isEmpty()) leaks.put(entry.getKey(), found);
        }

        // Every other reachable zone matrix / reports GET route, by template (cross-route fallout).
        int reachable = 0;
        for (AiviewReachableRoutes.Endpoint ep : AiviewReachableRoutes.reachable()) {
            if (!"GET".equals(ep.method())) continue;
            if (!ep.pathTemplate().startsWith("/api/v2/zone-matrix") && !ep.pathTemplate().startsWith("/api/v2/reports")) continue;
            reachable++;
            if (responses.containsKey(ep.key())) continue;
            if (ep.pathTemplate().contains("/runs/{") && ids.get("rawRunId") == null) continue;
            String path = resolve(ep.pathTemplate());
            Resp resp = get(path, cookie);
            Map<ValueClass, Integer> found = count(resp.everything(), planted.raw());
            if (!found.isEmpty()) leaks.put(ep.key(), found);
        }

        responses.forEach((route, resp) -> System.out.printf(Locale.ROOT, "AIVIEW_ZM01_SWEEP %3d %-64s masked=%-5s raw=%s%n",
                resp.status(), route, resp.maskedHeader(), leaks.getOrDefault(route, Map.of())));
        System.out.println("AIVIEW_ZM01_SUMMARY routes=" + targets.size() + " reachable_zm_reports_get=" + reachable
                + " planted_values=" + planted.raw().size() + " leak_routes=" + leaks.size());

        for (var entry : responses.entrySet()) {
            assertEquals(200, entry.getValue().status(), entry.getKey() + " HTTP status");
            assertEquals("true", entry.getValue().maskedHeader(), entry.getKey() + " X-Nexus-Masked header");
        }

        // The gap rows are present and masked: counted, named through the masked labels, never ranged.
        JsonNode summary = JSON.readTree(responses.get("GET /api/v2/zone-matrix/summary").body());
        JsonNode gaps = summary.path("zone_definition_gaps");
        assertEquals(2, gaps.size(), "aiview sees both stored gap rows");
        for (JsonNode gap : gaps) {
            assertTrue(gap.path("unassigned_private_ranges").isNull(), "aiview gap ranges are null");
            assertTrue(gap.path("range_count").asInt() >= 1, "aiview still sees how many ranges");
        }
        assertEquals(2, summary.path("zone_definition_gaps_total").asInt(), "gap total");
        assertTrue(summary.path("zone_definition_gaps_complete").asBoolean(), "gap rows are complete for the seeded policy");
        assertTrue(responses.get("GET /api/v2/zone-matrix/summary").body().contains(planted.gapRuleId()),
                "the opaque rule id of a gap row stays (it is an opaque id, not a name)");

        // The blocks never reach aiview, however they are asked for.
        for (String key : List.of("GET /api/v2/zone-matrix/versions/{id}?includeBlocks=true",
                "GET /api/v2/zone-matrix/versions/{id}?blocks=1")) {
            JsonNode version = JSON.readTree(responses.get(key).body());
            assertFalse(version.path("can").path("view_blocks").asBoolean(true), key + " can.view_blocks");
            for (JsonNode zone : version.path("zones")) {
                assertTrue(zone.path("blocks").isNull(), key + " zone blocks are null");
            }
        }

        // The report catalogue lists ZM-01 with its parameters; history lists only masked runs.
        JsonNode catalogue = JSON.readTree(responses.get("GET /api/v2/reports/catalogue").body());
        boolean zm01 = false;
        for (JsonNode t : catalogue.path("templates")) zm01 |= "ZM-01".equals(t.path("template_id").asText());
        assertTrue(zm01, "the catalogue lists ZM-01");
        assertFalse(catalogue.path("permissions").path("raw_view").asBoolean(true), "aiview has no raw_view permission");

        assertEquals(Map.of(), leaks, "surviving planted values per (route, value class)");
    }

    // ------------------------------------------------------------------ Test 3: aiview report preview, run, download

    @Test
    @Order(3)
    void aiviewZm01PreviewRunsAndFilesAreMaskedAndStampedWithZeroPlantedValues() throws Exception {
        String cookie = loginAsAiview();
        String csrf = csrfToken(cookie);

        Resp preview = post("/api/v2/reports/preview", reportBody("MASKED", null, null), cookie, csrf);
        assertEquals(200, preview.status(), "aiview ZM-01 preview status");
        assertEquals("true", preview.maskedHeader(), "preview X-Nexus-Masked header");
        assertEquals("MASKED", JSON.readTree(preview.body()).path("projection").asText(), "preview projection");
        assertEquals(Map.of(), count(preview.everything(), planted.raw()), "POST /api/v2/reports/preview survivors");

        // Filtered previews (the policy filter and an outcome filter) are masked the same way.
        Map<String, Object> filtered = reportBody("MASKED", null, null);
        filtered.put("policy_id", planted.policyId());
        filtered.put("outcome", "NOT_EVALUABLE");
        Resp filteredPreview = post("/api/v2/reports/preview", filtered, cookie, csrf);
        assertEquals(200, filteredPreview.status(), "aiview filtered ZM-01 preview status");
        assertEquals(Map.of(), count(filteredPreview.everything(), planted.raw()), "filtered preview survivors");

        for (String format : List.of("CSV", "PDF")) {
            JsonNode run = generate(cookie, csrf, "MASKED", format, null);
            String runId = run.path("run_id").asText();
            assertEquals("MASKED", run.path("projection").asText(), format + " run projection");
            assertTrue(run.path("downloadable").asBoolean(), format + " run downloadable");
            assertEquals(Map.of(), count(run.toString(), planted.raw()), format + " run detail survivors");

            Resp file = get("/api/v2/reports/runs/" + runId + "/download", cookie);
            assertEquals(200, file.status(), format + " download status");
            assertEquals("true", file.maskedHeader(), format + " download X-Nexus-Masked header");
            assertTrue(file.bytes().length > 100, format + " download is not empty");
            if ("PDF".equals(format)) {
                assertEquals("%PDF-", new String(file.bytes(), 0, 5, StandardCharsets.US_ASCII), "PDF header");
            }
            String text = fileText(format, file.bytes());
            assertTrue(text.contains("MASKED"), format + " file is stamped MASKED");
            assertTrue(text.toLowerCase(Locale.ROOT).contains("gap"), format + " file carries the zone definition gap section");
            assertEquals(Map.of(), count(file.headers() + "\n" + text, planted.raw()),
                    "GET /api/v2/reports/runs/{id}/download (" + format + ") headers, body and text survivors");
        }

        // History and detail (a) list the masked runs without a value; the RAW run of the administrator is not visible.
        Resp history = get("/api/v2/reports/runs", cookie);
        assertEquals(200, history.status(), "history status");
        assertEquals(Map.of(), count(history.everything(), planted.raw()), "history survivors");
        assertFalse(history.body().contains(ids.get("rawRunId")), "aiview history excludes the RAW run");
        for (String suffix : List.of("", "/download")) {
            Resp raw = get("/api/v2/reports/runs/" + ids.get("rawRunId") + suffix, cookie);
            assertTrue(raw.status() == 403 || raw.status() == 404, "RAW run" + suffix + " refused for aiview, got " + raw.status());
            assertEquals(Map.of(), count(raw.everything(), planted.raw()), "RAW run" + suffix + " refusal survivors");
        }
    }

    // ------------------------------------------------------------------ Test 4: refusals by design

    @Test
    @Order(4)
    void aiviewIsRefusedTheBlocksAppendixRawProjectionEvaluateRunsAndWitnessWithoutALeakOrSideEffect() throws Exception {
        String cookie = loginAsAiview();
        String csrf = csrfToken(cookie);
        long reportRuns = queryLong("select count(*) from report_run");
        long zmRuns = queryLong("select count(*) from zone_matrix_run");
        long accessRows = queryLong("select count(*) from zone_matrix_access_log");

        // ZM-38: the blocks appendix is refused for aiview, MASKED or RAW requested, on preview and on run.
        for (String projection : List.of("MASKED", "RAW")) {
            Resp preview = post("/api/v2/reports/preview", reportBody(projection, null, true), cookie, csrf);
            assertEquals(403, preview.status(), projection + " preview with the blocks appendix");
            assertEquals(Map.of(), count(preview.everything(), planted.raw()), projection + " appendix preview survivors");
            Resp run = post("/api/v2/reports/runs", reportBody(projection, "CSV", true), cookie, csrf);
            assertEquals(403, run.status(), projection + " run with the blocks appendix");
            assertTrue(run.body().contains("BLOCKS_NOT_PERMITTED") || run.body().contains("RAW_VIEW_REFUSED"),
                    projection + " appendix refusal code");
            assertEquals(Map.of(), count(run.everything(), planted.raw()), projection + " appendix run survivors");
        }
        Resp maskedAppendix = post("/api/v2/reports/runs", reportBody("MASKED", "PDF", true), cookie, csrf);
        assertEquals(403, maskedAppendix.status(), "MASKED appendix run status");
        assertTrue(maskedAppendix.body().contains("BLOCKS_NOT_PERMITTED"), "MASKED appendix refusal code");

        // ZM-31: a RAW projection is refused for aiview (never held, whatever else it is bound to).
        Resp rawPreview = post("/api/v2/reports/preview", reportBody("RAW", null, null), cookie, csrf);
        assertEquals(403, rawPreview.status(), "RAW preview refused for aiview");
        assertTrue(rawPreview.body().contains("RAW_VIEW_REFUSED"), "RAW preview refusal code");
        assertEquals(Map.of(), count(rawPreview.everything(), planted.raw()), "RAW preview refusal survivors");
        for (String format : List.of("CSV", "PDF")) {
            Resp rawRun = post("/api/v2/reports/runs", reportBody("RAW", format, null), cookie, csrf);
            assertEquals(403, rawRun.status(), "RAW " + format + " run refused for aiview");
            assertTrue(rawRun.body().contains("RAW_VIEW_REFUSED"), "RAW run refusal code");
            assertEquals(Map.of(), count(rawRun.everything(), planted.raw()), "RAW run refusal survivors");
        }

        // A value outside the summary's closed outcome list is a 400 and leaks nothing.
        Resp badOutcome = get("/api/v2/zone-matrix/summary?outcome=COMPLIANT", cookie);
        assertEquals(400, badOutcome.status(), "an outcome outside the closed list is refused");
        assertEquals(Map.of(), count(badOutcome.everything(), planted.raw()), "bad outcome refusal survivors");

        // ZM-33 / ZM-31: evaluation, runs and the witness are not aiview routes.
        Resp evaluate = post("/api/v2/zone-matrix/evaluate", Map.of("policy_id", planted.policyId()), cookie, csrf);
        assertEquals(403, evaluate.status(), "aiview is refused POST /api/v2/zone-matrix/evaluate");
        assertEquals(Map.of(), count(evaluate.everything(), planted.raw()), "evaluate refusal survivors");
        Resp start = post("/api/v2/zone-matrix/runs", Map.of("policy_id", planted.policyId()), cookie, csrf);
        assertEquals(403, start.status(), "aiview is refused POST /api/v2/zone-matrix/runs");
        assertEquals(Map.of(), count(start.everything(), planted.raw()), "run start refusal survivors");
        Resp witness = get("/api/v2/zone-matrix/findings/" + ids.get("findingId") + "/witness", cookie);
        assertEquals(403, witness.status(), "aiview is refused the finding witness");
        assertEquals(Map.of(), count(witness.everything(), planted.raw()), "witness refusal survivors");

        // No side effect of any refusal: no report run, no zone matrix run, no access-log row.
        assertEquals(reportRuns, queryLong("select count(*) from report_run"), "refusals create no report_run row");
        assertEquals(zmRuns, queryLong("select count(*) from zone_matrix_run"), "refusals create no zone_matrix_run row");
        assertEquals(accessRows, queryLong("select count(*) from zone_matrix_access_log"),
                "aiview reads and refusals write no zone_matrix_access_log row");
    }

    // ------------------------------------------------------------------ Test 5: counter self-check

    @Test
    @Order(5)
    void counterSeesEverySpellingWithoutPrefixFalsePositives() {
        Map<String, ValueClass> raw = Map.of("192.0.2.16", ValueClass.ADDRESS, "fd12:3456::", ValueClass.ADDRESS,
                "zn-xabcdef01-database", ValueClass.ZONE_NAME);
        assertEquals(Map.of(ValueClass.ADDRESS, 2), count("[\"192.0.2.16/30\",\"192-0-2-16\",\"192.0.2.160\"]", raw));
        assertEquals(Map.of(ValueClass.ADDRESS, 3),
                count("FD12:3456::/48 fd12:3456:0:0:0:0:0:0 fd12:3456:0000:0000:0000:0000:0000:0000 fd12:3456::7", raw));
        assertEquals(Map.of(ValueClass.ZONE_NAME, 1), count("zone ZN-XABCDEF01-DATABASE", raw));
        assertEquals(Map.of(), count("{\"zone\":\"ZONE-1\",\"policy\":\"POL-3\"}", raw));
        assertNotNull(planted);
    }

    // ------------------------------------------------------------------ path templates

    private static final String UNKNOWN_ID = "00000000-0000-4000-8000-0000000000aa";

    private static String resolve(String template) {
        Map<String, String> byName = new LinkedHashMap<>();
        byName.put("runId", ids.get("rawRunId"));
        byName.put("id", ids.get("versionId"));
        byName.put("findingId", ids.get("findingId"));
        Matcher m = Pattern.compile("\\{([^}/:]+)(?::[^}]*)?}").matcher(template);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(out, Matcher.quoteReplacement(enc(byName.getOrDefault(m.group(1), UNKNOWN_ID))));
        }
        m.appendTail(out);
        return out.toString();
    }
}
