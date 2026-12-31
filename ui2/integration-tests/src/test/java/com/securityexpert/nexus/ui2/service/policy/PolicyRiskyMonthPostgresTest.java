package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.RiskyMonthSchema;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

/**
 * Monthly risky rules on a real PostgreSQL 16, through the real publisher (and so the real rule history), writer, reads and controller:
 * write, rewrite, older never over newer, every "why" the history can give, not comparable policies, retention, cascade, the audit log
 * without names, and the export for none, one, several and unknown policies. Synthetic names only.
 */
class PolicyRiskyMonthPostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final Instant NOVEMBER = Instant.parse("2026-11-20T06:00:00Z"), DECEMBER = Instant.parse("2026-12-20T06:00:00Z");
    static final String MAIN = "11111111-0000-4000-8000-000000000001", SECOND = "11111111-0000-4000-8000-000000000002",
        UNREAD = "11111111-0000-4000-8000-000000000003", ABSENT = "11111111-0000-4000-8000-0000000000ff";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll static void create() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_risky_month");
        RiskyMonthSchema.apply(fixture);
        RiskyMonthSchema.apply(fixture); // repeatable
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private static Cell cell(String... refs) { return new Cell(List.of(refs), false); }

    private static Rule rule(int number, String source, boolean enabled) {
        return new Rule("r" + number, "uuid-month-" + number, number, "RULE-TEST-" + number, enabled, cell(source), cell("h2"), cell("svc"),
            cell(), "Accept", "Log", "", Map.of());
    }

    static PolicySnapshot snapshot(String id, Instant at, List<Rule> rules, List<String> groupMembers) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("h1", new PolicyObject("h1", "OBJ-HOST-1", "host", List.of(), List.of("ipv4-address: 192.0.2.1"), "RESOLVED"));
        objects.put("h2", new PolicyObject("h2", "OBJ-HOST-2", "host", List.of(), List.of("ipv4-address: 192.0.2.2"), "RESOLVED"));
        objects.put("all4", new PolicyObject("all4", "OBJ-ALL-V4", "network", List.of(), List.of("ip-netmask: 0.0.0.0/0"), "RESOLVED"));
        objects.put("g", new PolicyObject("g", "OBJ-GROUP-1", "group", groupMembers, List.of(), "RESOLVED"));
        objects.put("svc", new PolicyObject("svc", "OBJ-SVC-443", "service-tcp", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        var metadata = new PolicySnapshot.Metadata(id, "mgr-month", "MGR-BRAVO-01", "CP", "dom-month", "DOM-TANGO-1",
            "POL-ALPHA-" + id.substring(id.length() - 1), at.toString(), "artefact-month", List.of());
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("sec", "OBJ-SECTION-1", "CP access layer", null, rules)), objects);
    }

    private static void save(PolicySnapshot s) throws Exception {
        assertTrue(new PolicySnapshotRepository(tx).save(new PolicySnapshotRepository.Stored(s.metadata().id(), s.metadata().collectedAt(),
            JSON.writeValueAsString(s.metadata()), JSON.writeValueAsString(s)), "synthetic-actor", "policy_collect_publish"));
    }

    private static PolicyQueryService query() { return new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32])); }

    private static Clock at(String instant) { return Clock.fixed(Instant.parse(instant), ZoneOffset.UTC); }

    private static void drain(PolicyRiskyMonthWriter writer) {
        for (int i = 0; i < 50; i++) if (writer.runOnce() == PolicyRiskyMonthWriter.Outcome.IDLE) return;
        fail("the writer did not settle");
    }

    private static HttpServletRequest request() {
        return (HttpServletRequest) Proxy.newProxyInstance(HttpServletRequest.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class},
            (proxy, method, args) -> null);
    }

    private static JsonNode body(ResponseEntity<?> response) {
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        return JSON.valueToTree(((PolicyResponse) response.getBody()).body());
    }

    /** The rows of sheet 1 and sheet 2, the header row not counted. */
    private static int[] rows(ResponseEntity<?> response) throws IOException {
        assertEquals(200, response.getStatusCode().value());
        int[] out = new int[2];
        // Read by the central directory, as Excel does: the streaming writer's entries cannot be read as a plain stream.
        var file = java.nio.file.Files.createTempFile("risky-months-test", ".xlsx");
        try {
            java.nio.file.Files.write(file, (byte[]) response.getBody());
            try (var zip = new java.util.zip.ZipFile(file.toFile())) {
                for (int sheet = 1; sheet <= 2; sheet++) {
                    var entry = zip.getEntry("xl/worksheets/sheet" + sheet + ".xml");
                    String xml = new String(zip.getInputStream(entry).readAllBytes(), StandardCharsets.UTF_8);
                    out[sheet - 1] = xml.split("<row ", -1).length - 2;
                }
            }
        } finally {
            java.nio.file.Files.delete(file);
        }
        return out;
    }

    private static long count(String sql) throws Exception {
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement(); ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getLong(1);
        }
    }

    @Test void twoMonthsFromThePublisherToTheReportAndAway() throws Exception {
        var repository = new PolicyRiskyMonthRepository(tx);
        var controller = new PolicyRiskyMonthController(new PolicyRiskyMonthReader(repository, JSON), new TopologyNamePseudonymizer(new byte[32]),
            new PolicyBulkhead(), at("2026-12-25T06:00:00Z"));

        // No month stored yet: an answer, never an error.
        JsonNode empty = body(controller.months(""));
        assertTrue(empty.path("month").isNull());
        assertEquals(0, empty.path("months").size());
        assertEquals(0, empty.path("policies").size());

        save(snapshot(MAIN, NOVEMBER, List.of(rule(1, "any", true), rule(2, "h1", true), rule(4, "any", false), rule(5, "any", true),
            rule(6, "any", true), rule(7, "any", true), rule(8, "g", true)), List.of("h1")));
        save(snapshot(SECOND, NOVEMBER, List.of(rule(1, "any", true)), List.of("h1")));
        drain(writer(at("2026-11-25T06:00:00Z")));
        assertEquals(2, count("select count(*) from policy_risky_month"));

        // A later collection of the same month rewrites its row; an older one never does.
        Instant later = NOVEMBER.plusSeconds(3600);
        save(snapshot(SECOND, later, List.of(rule(1, "any", true), rule(2, "any", true)), List.of("h1")));
        drain(writer(at("2026-11-25T06:00:00Z")));
        assertEquals(2, count("select risky from policy_risky_month where policy_id = '" + SECOND + "' and month = '2026-11-01'"));
        var older = new PolicyRiskyMonthRepository.Month(SECOND, LocalDate.parse("2026-11-01"), NOVEMBER, "READ", 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        assertEquals(PolicyRiskyMonthRepository.Written.SNAPSHOT_CHANGED, repository.write(older, List.of()));

        save(snapshot(MAIN, DECEMBER, List.of(rule(1, "any", true), rule(2, "any", true), rule(3, "any", true), rule(4, "any", true),
            rule(5, "any", false), rule(7, "h1", true), rule(8, "g", true)), List.of("h1", "all4")));
        drain(writer(at("2026-12-25T06:00:00Z")));
        save(snapshot(UNREAD, DECEMBER, List.of(rule(1, "h1", true)), List.of("h1")));

        JsonNode overview = body(controller.months(""));
        assertEquals("2026-12", overview.path("month").asText());
        assertEquals("2026-11", overview.path("previousMonth").asText());
        assertTrue(overview.path("open").asBoolean());
        assertEquals(List.of("2026-12", "2026-11"), JSON.convertValue(overview.path("months"), List.class));
        Map<String, JsonNode> policies = new HashMap<>();
        overview.path("policies").forEach(p -> policies.put(p.path("policyId").asText(), p));
        assertEquals(Set.of(MAIN, SECOND, UNREAD), policies.keySet(), "every stored policy is listed");
        assertTrue(policies.get(UNREAD).path("current").isNull());
        assertEquals("NOT_READ", policies.get(UNREAD).path("reason").asText());
        assertEquals("NOT_READ", policies.get(SECOND).path("reason").asText());
        assertEquals(2, policies.get(SECOND).path("previous").path("risky").asInt());
        var main = policies.get(MAIN);
        assertTrue(main.path("comparable").asBoolean());
        assertEquals(4, main.path("added").asInt());
        assertEquals(3, main.path("removed").asInt());
        assertEquals(0, main.path("evaluableChanged").asInt());
        assertEquals(1, overview.path("totals").path("comparable").asInt());
        assertEquals(2, overview.path("totals").path("notComparable").asInt());
        assertEquals(main.path("current").path("risky").asInt(), overview.path("totals").path("current").asInt());
        assertFalse(overview.toString().contains("HIGH_RISK"));

        JsonNode rules = body(controller.rules("2026-12", MAIN));
        Map<Integer, String> why = new TreeMap<>();
        rules.path("rules").forEach(r -> why.put(r.path("number").asInt(), r.path("change").asText() + " " + r.path("why").asText()));
        assertEquals(Map.of(1, "STAYED null", 2, "ADDED WIDENED", 3, "ADDED NEW_RULE", 4, "ADDED ENABLED", 5, "REMOVED DISABLED",
            6, "REMOVED DELETED", 7, "REMOVED NARROWED", 8, "ADDED OBJECT_CHANGED"), why);
        // The month before has no earlier one: its rules are listed, none of them called new.
        JsonNode first = body(controller.rules("2026-11", MAIN));
        assertEquals("NO_PREVIOUS", first.path("reason").asText());
        first.path("rules").forEach(r -> assertEquals("STAYED", r.path("change").asText()));
        assertEquals(400, controller.rules("2026-13", MAIN).getStatusCode().value());
        assertEquals(404, controller.rules("2026-12", ABSENT).getStatusCode().value());

        // The export: none (every policy, added and removed only), one, several, unknown.
        assertArrayEquals(new int[] {3, 7}, rows(controller.xlsx("2026-12", null, request())));
        assertArrayEquals(new int[] {1, 8}, rows(controller.xlsx("2026-12", List.of(MAIN), request())));
        assertArrayEquals(new int[] {3, 8}, rows(controller.xlsx("2026-12", List.of(MAIN, SECOND, UNREAD), request())));
        assertEquals(404, controller.xlsx("2026-12", List.of(MAIN, ABSENT), request()).getStatusCode().value());
        assertEquals(400, controller.xlsx("2026-1", null, request()).getStatusCode().value());
        assertEquals(400, controller.xlsx("", Collections.nCopies(201, MAIN), request()).getStatusCode().value());

        // Audit: rows and counts of the header table, never a rule or object name.
        assertTrue(count("select count(*) from audit_log where table_name = 'policy_risky_month'") > 0);
        assertEquals(0, count("select count(*) from audit_log where table_name like 'policy_risky_month%' "
            + "and (coalesce(after_state::text, '') || coalesce(before_state::text, '')) ~ '(RULE-TEST|OBJ-)'"));

        // Retention: 24 months; the writer removes what is older, rules with it.
        assertEquals(PolicyRiskyMonthRepository.Written.WRITTEN, repository.write(new PolicyRiskyMonthRepository.Month(UNREAD,
            LocalDate.parse("2024-12-01"), DECEMBER, "READ", 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0), List.of()));
        drain(writer(at("2026-12-25T06:00:00Z")));
        assertEquals(0, count("select count(*) from policy_risky_month where month = '2024-12-01'"));
        assertEquals(2, count("select count(distinct month) from policy_risky_month"));

        // Rows go with the policy.
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement()) {
            s.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), set_config('app.action_id', 'policy_collect_publish', false)");
            s.executeUpdate("delete from policy_snapshot where policy_id = '" + MAIN + "'");
        }
        assertEquals(0, count("select count(*) from policy_risky_month where policy_id = '" + MAIN + "'"));
        assertEquals(0, count("select count(*) from policy_risky_month_rule where policy_id = '" + MAIN + "'"));
    }

    private static PolicyRiskyMonthWriter writer(Clock clock) {
        return new PolicyRiskyMonthWriter(PolicyRiskyMonthWriter.Store.of(new PolicyRiskyMonthRepository(tx)),
            PolicyRiskyMonthWriter.Engine.of(query()), new PolicyBackgroundLock(), clock);
    }

    @Test void theDesignNoteHoldsTheSameSql() throws Exception {
        String note = Files.readString(Path.of("..", "..", "docs", "design", "MONTHLY_RISKY_RULES_2027_01_01.md"));
        int start = note.indexOf("```sql\n") + 7;
        assertEquals(RiskyMonthSchema.sql().strip(), note.substring(start, note.indexOf("\n```", start)).strip());
    }
}
