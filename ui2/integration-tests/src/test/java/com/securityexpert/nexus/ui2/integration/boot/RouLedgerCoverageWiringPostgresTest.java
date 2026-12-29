package com.securityexpert.nexus.ui2.integration.boot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.ConfigurableApplicationContext;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerAdmin;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRuleDetail;

/**
 * ROU-L4, L5, L8 and L9 end to end through the production wiring: the real service application is booted and its own intake, upload
 * delete and rule detail beans are used, so the coverage words exist only if the application itself wires the recompute (nothing here
 * sets the hook). Days are relative to today and inside the correction window; synthetic values only.
 */
class RouLedgerCoverageWiringPostgresTest {
    private static final String ACTOR = "actor-synthetic-wiring";
    private static final String POLICY = "policy-synthetic-wiring";
    private static final String LOGS = "11111111-1111-4111-8111-111111111111";
    private static final String SILENT = "22222222-2222-4222-8222-222222222222";
    private static final String UNKNOWN_LOG = "33333333-3333-4333-8333-333333333333";
    private static final String HEADER = "src,dst,port,proto,rule,gw,n,first,last\n";
    private static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto",
        "rule", "rule", "device", "gw", "count", "n", "time", "first", "lastTime", "last");
    private static final LocalDate TODAY = LocalDate.now(ZoneOffset.UTC);
    private static final LocalDate D1 = TODAY.minusDays(6), D2 = TODAY.minusDays(5), D3 = TODAY.minusDays(4), D4 = TODAY.minusDays(3),
        D5 = TODAY.minusDays(2), D6 = TODAY.minusDays(1);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Ui2PostgresFixture database;
    private static ConfigurableApplicationContext context;
    private static RouLedgerDayIntake intake;
    private static RouLedgerAdmin admin;

    @BeforeAll
    static void boot() throws Exception {
        database = Ui2PostgresFixture.createAndMigrate("rou_wiring");
        Path workDir = Files.createTempDirectory("ui2-rouwiring-");
        String key = Base64.getEncoder().encodeToString(new byte[32]);
        Map<String, Object> properties = Map.ofEntries(
            Map.entry("server.port", "0"),
            Map.entry("server.address", "127.0.0.1"),
            Map.entry("ui2.db.url", database.databaseJdbcUrl()),
            Map.entry("ui2.db.user-file", database.appUserCredentialFile().toString()),
            Map.entry("ui2.db.password-file", database.appPasswordCredentialFile().toString()),
            Map.entry("ui2.db.migrate-user-file", database.migrateUserCredentialFile().toString()),
            Map.entry("ui2.db.migrate-password-file", database.migratePasswordCredentialFile().toString()),
            Map.entry("ui2.role-binding.group-reference-key-file", database.extraSecretFile("role-binding-key", key).toString()),
            Map.entry("ui2.credential-store.key-file", database.extraSecretFile("credential-store-key", key).toString()),
            Map.entry("ui2.failover.master-key-file", workDir.resolve("failover.key").toString()),
            Map.entry("ui2.packet-analysis.root", workDir.resolve("pa").toString()),
            Map.entry("ui2.sanitizer.work-dir", workDir.resolve("sanitizer").toString()),
            Map.entry("ui2.scheduling.enabled", "false"),
            Map.entry("spring.main.banner-mode", "off"));
        SpringApplication application = new SpringApplication(Ui2Application.class);
        application.setWebApplicationType(WebApplicationType.SERVLET);
        context = application.run(properties.entrySet().stream()
            .map(entry -> "--" + entry.getKey() + "=" + entry.getValue()).toArray(String[]::new));
        intake = context.getBean(RouLedgerDayIntake.class);
        admin = context.getBean(RouLedgerAdmin.class);
        store(TODAY.minusDays(20) + "T00:00:00Z", "RULE-SYNTH-LOGS");
        admin.confirmAlias(ACTOR, POLICY, "GW-LOG-1", "device-1");
        admin.confirmAlias(ACTOR, POLICY, "GW-LOG-2", "device-2");
    }

    @AfterAll
    static void stop() {
        if (context != null) context.close();
        if (database != null) database.close();
    }

    @Test
    void uploadedSupersededSplitAndDeletedDaysCarryTheirCoverageWords() throws Exception {
        // D1 goes in as two files, one per gateway (PO 2026-12-02): the day is partial after the first and covered after the second.
        var part1 = ingest(HEADER + row("192.0.2.8", LOGS, "GW-LOG-1", D1) + row("192.0.2.10", LOGS, "GW-LOG-1", D1), Outcome.ACCEPTED);
        assertEquals("PARTIAL_GATEWAYS", words(LOGS).get(D1.toString()));
        var part2 = ingest(HEADER + row("192.0.2.8", LOGS, "GW-LOG-2", D1), Outcome.ACCEPTED);
        assertEquals("COVERED", words(LOGS).get(D1.toString()));
        // D2, D3: both gateways, hostB carries nothing. D4: one gateway only. D5: a row without a rule identity.
        ingest(bothGateways(D2), Outcome.ACCEPTED);
        ingest(bothGateways(D3), Outcome.ACCEPTED);
        ingest(HEADER + row("192.0.2.8", LOGS, "GW-LOG-1", D4), Outcome.ACCEPTED);
        ingest(bothGateways(D5) + row("192.0.2.8", "", "GW-LOG-1", D5), Outcome.ACCEPTED);
        assertEquals("DEGRADED", words(LOGS).get(D5.toString()));
        // A superseding file of the same gateways replaces the word too.
        ingest(bothGateways(D5), Outcome.SUPERSEDED);
        // D6: the rule changed that day.
        store(D6 + "T00:30:00Z", "RULE-SYNTH-LOGS-2");
        ingest(bothGateways(D6), Outcome.ACCEPTED);

        // ROU-L4: COVERED only with every gateway, a logged and unchanged rule and nothing unattributable; otherwise one named word.
        assertEquals(Map.of(D1.toString(), "COVERED", D2.toString(), "COVERED", D3.toString(), "COVERED",
            D4.toString(), "PARTIAL_GATEWAYS", D5.toString(), "COVERED", D6.toString(), "RULE_CHANGED"), words(LOGS));
        // ROU-L5: a rule that does not log, or whose log setting is not in the table, is never counted and never NOT_SEEN.
        assertEquals(Map.of("NOT_LOGGED", 6L), wordCounts(SILENT));
        assertEquals(Map.of("LOG_UNKNOWN", 6L), wordCounts(UNKNOWN_LOG));

        // ROU-L8: hostB was last seen on D1; only the covered days D2, D3, D5 count, far below 90, so it stays under observation.
        Map<String, Object> hostB = member(LOGS, "hostB");
        assertEquals("NOT_SEEN", hostB.get("ledgerState"));
        assertEquals(3, hostB.get("notSeenCoveredDays"));
        assertEquals("UNDER_OBSERVATION", hostB.get("ledgerObservation"));
        assertEquals("USED", member(LOGS, "hostA").get("ledgerState"));
        // ROU-L9: NOT_AUDITABLE and UNKNOWN members count no day and are never a candidate.
        Map<String, Object> silent = member(SILENT, "hostC"), unknown = member(UNKNOWN_LOG, "hostD");
        assertEquals("NOT_AUDITABLE", silent.get("ledgerState"));
        assertEquals("UNKNOWN", unknown.get("ledgerState"));
        for (var entry : List.of(silent, unknown)) {
            assertNull(entry.get("notSeenCoveredDays"));
            assertNull(entry.get("ledgerObservation"));
        }
        for (String rule : List.of(SILENT, UNKNOWN_LOG)) assertEquals(0, detail(rule).get("coveredDays"));

        // Deleting one file of D1 recomputes the day from what remains; deleting the last leaves the day with no word.
        var first = admin.deleteUpload(ACTOR, POLICY, part2.uploadId());
        assertTrue(first.coverageRecomputed());
        assertEquals("PARTIAL_GATEWAYS", words(LOGS).get(D1.toString()));
        admin.deleteUpload(ACTOR, POLICY, part1.uploadId());
        assertNull(words(LOGS).get(D1.toString()));
    }

    private static RouLedgerDayIntake.Result ingest(String text, Outcome expected) throws Exception {
        var result = intake.ingest(ACTOR, POLICY, new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), MAPPING);
        assertEquals(expected, result.outcome());
        assertTrue(result.coverageRecomputed(), "the application wires the coverage recompute into the intake");
        return result;
    }

    private static String row(String source, String rule, String gateway, LocalDate day) {
        return source + ",198.51.100.8,443,tcp," + rule + "," + gateway + ",1," + day + "T01:00:00Z," + day + "T02:00:00Z\n";
    }

    /** hostA only, on both gateways. */
    private static String bothGateways(LocalDate day) {
        return HEADER + row("192.0.2.8", LOGS, "GW-LOG-1", day) + row("192.0.2.8", LOGS, "GW-LOG-2", day);
    }

    private static Map<String, Object> detail(String ruleUuid) {
        PolicySnapshot snapshot = context.getBean(PolicyQueryService.class).find(POLICY).orElseThrow();
        String ruleId = snapshot.sections().get(0).rules().stream().filter(r -> r.uuid().equals(ruleUuid)).findFirst().orElseThrow().id();
        return context.getBean(RouLedgerRuleDetail.class).detail(snapshot, ruleId).orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> coverageDays(String ruleUuid) {
        return (List<Map<String, Object>>) detail(ruleUuid).get("coverageDayList");
    }

    private static Map<String, String> words(String ruleUuid) {
        return coverageDays(ruleUuid).stream().collect(Collectors.toMap(d -> (String) d.get("day"), d -> (String) d.get("word")));
    }

    private static Map<String, Long> wordCounts(String ruleUuid) {
        return coverageDays(ruleUuid).stream().collect(Collectors.groupingBy(d -> (String) d.get("word"), Collectors.counting()));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> member(String ruleUuid, String objectId) {
        return ((List<Map<String, Object>>) detail(ruleUuid).get("members")).stream()
            .filter(m -> objectId.equals(m.get("objectId"))).findFirst().orElseThrow();
    }

    private static void store(String collectedAt, String nameOfLoggedRule) throws Exception {
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        int last = 8;
        for (String host : List.of("hostA", "hostB", "hostC", "hostD")) {
            objects.put(host, new PolicyObject(host, "OBJ-" + host, "address", List.of(), List.of("ipv4-address: 192.0.2." + last), "RESOLVED"));
            last += 2;
        }
        objects.put("pair", new PolicyObject("pair", "OBJ-pair", "group", List.of("hostA", "hostB"), List.of(), "RESOLVED"));
        objects.put("port", new PolicyObject("port", "OBJ-port", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        List<Rule> rules = List.of(
            rule("r1", LOGS, nameOfLoggedRule, "pair", "start=no, end=yes", true),
            rule("r2", SILENT, "RULE-SYNTH-SILENT", "hostC", "start=no, end=no", false),
            rule("r3", UNKNOWN_LOG, "RULE-SYNTH-UNKNOWN", "hostD", "start=no, end=yes", false));
        var meta = new Metadata(POLICY, "src-1", "MGR-SYNTH", "PAN", "container-1", "DOM-TANGO-01", "POL-SYNTH", collectedAt, "a1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC"), new Target("device-2", "FW-JULIET-06", "vsys1", "IN_SYNC")));
        var snapshot = new PolicySnapshot(meta, List.of(new Section("sec-1", "Pre rules", "Shared", null, rules)), objects);
        new PolicySnapshotRepository(context.getBean(TransactionBoundary.class)).save(
            new PolicySnapshotRepository.Stored(POLICY, collectedAt, MAPPER.writeValueAsString(meta), MAPPER.writeValueAsString(snapshot)),
            ACTOR, "policy_collect");
    }

    private static Rule rule(String id, String uuid, String name, String source, String log, boolean forwarded) {
        Map<String, List<String>> extras = new HashMap<>(Map.of("from", List.of("any"), "to", List.of("any")));
        if (forwarded) extras.put("log-setting", List.of("LOG-PROFILE-SYNTH"));
        return new Rule(id, uuid, 1, name, true, new Cell(List.of(source), false), new Cell(List.of("any"), false),
            new Cell(List.of("port"), false), new Cell(List.of("any"), false), "allow", log, "", extras);
    }
}
