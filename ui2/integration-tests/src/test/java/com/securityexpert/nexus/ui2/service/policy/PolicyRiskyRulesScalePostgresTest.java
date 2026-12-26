package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.JooqZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import org.jooq.ExecuteContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.impl.DefaultConfiguration;
import org.jooq.impl.DefaultExecuteListener;
import org.jooq.impl.DefaultExecuteListenerProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The risky-rules table and the fleet counts on a real PostgreSQL 16 at the size of the live estate: {@link #POLICIES} stored
 * policies, one of {@link #BIG_RULES} rules, several collections and count collections per policy (only the newest rule-complete
 * snapshot may be read). The bounds are load-independent: statements and snapshot documents read, and no shadowing analysis.
 * The answers are compared with the ones the former path (hygiene analysis and insight report) gives. Synthetic data only.
 */
class PolicyRiskyRulesScalePostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final int POLICIES = 100, BIG_RULES = 10_000, SMALL_RULES = 200;
    static final String BIG = "policy-scale-000", SMALL_PAN = "policy-scale-001", SMALL_CP = "policy-scale-002";
    static final Instant T1 = Instant.parse("2026-12-01T06:00:00Z"), T2 = T1.plusSeconds(86400), T3 = T2.plusSeconds(86400), T4 = T3.plusSeconds(86400);
    private static final String ACTOR = "synthetic-actor", ACTION = "policy_collect_publish";

    static String id(int i) { return String.format("policy-scale-%03d", i); }

    static void seed(TransactionBoundary tx) throws Exception {
        var snapshots = new PolicySnapshotRepository(tx);
        var counts = new PolicyInsightCountRepository(tx);
        for (int i = 0; i < POLICIES; i++) {
            int rules = i == 0 ? BIG_RULES : SMALL_RULES;
            var older = snapshot(i, rules, T1, List.of());
            var current = snapshot(i, rules, T3, List.of());
            assertTrue(save(snapshots, older));
            assertTrue(save(snapshots, snapshot(i, rules, T2, List.of())));
            assertTrue(save(snapshots, current));
            // A newer collection that lost a layer keeps the last rule-complete one current.
            assertTrue(!save(snapshots, snapshot(i, 5, T4, List.of(new PolicySnapshot.CollectionFailure("layer-lost", "POLICY_PAGE_FAILED")))));
            for (Instant at : List.of(T1, T2, T3))
                counts.write(new Header(null, id(i), at, "mgr-scale", "dom-scale", vendor(i), "COUNTED", null, 180, 14, LocalDate.parse(at.toString().substring(0, 10)),
                    PolicyInsightCounts.DEFINITION_VERSION, new Facts(3, 0, 0, 0, 0, 0, 2, 1, 0, 2, 0)),
                    List.of(new CountRow("FINDING", "I1", "PROVEN", "REDUNDANT", "NONE", "NONE", 1 + i % 7)));
        }
    }

    private static boolean save(PolicySnapshotRepository repository, PolicySnapshot snapshot) throws Exception {
        return repository.save(new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
            JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot)), ACTOR, ACTION);
    }

    static String vendor(int i) { return i % 2 == 0 ? "CP" : "PAN"; }

    private static PolicyObject object(String id, String name, String type, List<String> members, String... values) {
        return new PolicyObject(id, name, type, members, List.of(values), "RESOLVED");
    }

    /** One synthetic package: hosts, networks, groups and services in the proportions of a large rulebase, deterministic by {@code i}. */
    static PolicySnapshot snapshot(int i, int ruleCount, Instant at, List<PolicySnapshot.CollectionFailure> failures) {
        int hosts = ruleCount / 4 + 20, groups = ruleCount / 40 + 10, services = 120;
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        for (int h = 0; h < hosts; h++)
            objects.put("h" + h, object("h" + h, "OBJ-HOST-" + h, "address", List.of(), "ipv4-address: " + (h % 2 == 0 ? "192.0.2." : "198.51.100.") + (h / 2 % 254 + 1)));
        for (int n = 0; n < 40; n++)
            objects.put("n" + n, object("n" + n, "OBJ-NET-" + n, "address", List.of(), "ip-netmask: " + (n % 2 == 0 ? "192.0.2." : "198.51.100.") + (n / 2 % 16 * 16) + "/28"));
        for (int g = 0; g < groups; g++) {
            List<String> members = new ArrayList<>();
            for (int m = 0; m < 8; m++) members.add("h" + (g * 7 + m * 13) % hosts);
            members.add("n" + g % 40);
            objects.put("g" + g, new PolicyObject("g" + g, "OBJ-GROUP-" + g, "group", members, List.of(), "RESOLVED"));
        }
        for (int s = 0; s < services; s++)
            objects.put("s" + s, object("s" + s, "OBJ-SVC-" + s, "service", List.of(), "protocol: tcp", "port: " + (s < 6 ? List.of(21, 23, 80, 389, 8080, 443).get(s) : 1000 + s)));
        var random = new Random(20261223L + i);
        List<Section> sections = new ArrayList<>();
        int number = 0;
        for (int part = 0; part < 4; part++) {
            List<Rule> rules = new ArrayList<>();
            for (int r = 0; r < ruleCount / 4 + (part < ruleCount % 4 ? 1 : 0); r++) {
                number++;
                String source = pick(random, hosts, groups, 3), destination = pick(random, hosts, groups, 4);
                String service = random.nextInt(100) < 5 ? "any" : "s" + random.nextInt(services);
                var rule = new Rule("r" + number, "u" + i + "-" + number, number, "RULE-TEST-" + number, random.nextInt(100) >= 3,
                    new Cell(List.of(source), false), new Cell(List.of(destination), false), new Cell(List.of(service), false),
                    new Cell(List.of(), false), random.nextInt(100) < 5 ? "Drop" : "Accept", "Log", "",
                    number % 97 == 0 ? Map.of("source-user", List.of("OBJ-USERS-" + number % 5))
                        : number % 89 == 0 ? Map.of("security-group", List.of("OBJ-SGT-" + number % 3)) : Map.of());
                rules.add(rule.withHitCounts(new HitCounts((long) random.nextInt(1000), null, "2026-11-30T08:00:00Z", "panorama", at.toString(), null, List.of())));
            }
            sections.add(new Section("sec-" + part, "OBJ-SECTION-" + part, "CP".equals(vendor(i)) ? "CP access layer" : "Pre rules", null, rules));
        }
        var metadata = new PolicySnapshot.Metadata(id(i), "mgr-scale", "MGR-BRAVO-01", vendor(i), "dom-scale-" + i % 25, "DOM-TANGO-" + i % 25, "POL-ALPHA-" + i,
            at.toString(), "artefact-" + i, List.of());
        return new PolicySnapshot(metadata, sections, objects, failures);
    }

    private static String pick(Random random, int hosts, int groups, int anyPercent) {
        int roll = random.nextInt(100);
        if (roll < anyPercent) return "any";
        return roll < 40 ? "g" + random.nextInt(groups) : "h" + random.nextInt(hosts);
    }

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary plain, recorded;
    private static final List<String> SQL = Collections.synchronizedList(new ArrayList<>());

    @BeforeAll static void create() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_risky_scale");
        plain = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        var configuration = new DefaultConfiguration().set(fixture.appDataSource()).set(SQLDialect.POSTGRES)
            .set(new DefaultExecuteListenerProvider(new DefaultExecuteListener() {
                @Override public void executeStart(ExecuteContext ctx) { SQL.add(ctx.sql()); }
            }));
        recorded = new JooqTransactionBoundary(DSL.using(configuration));
        seed(plain);
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private PolicyQueryService service(TransactionBoundary tx) {
        var service = new PolicyQueryService(tx, JSON, names, null, ips);
        service.setZoneMatrixRuns(new JooqZoneMatrixRunRepository(tx));
        return service;
    }

    private static long documentReads(List<String> statements) {
        return statements.stream().filter(s -> s.contains("snapshot::text") && s.contains("from policy_snapshot")).count();
    }

    @Test void theRiskyRulesReadRunsNoAnalysisAndNoStatementPerRule() {
        var service = service(recorded);
        service.setHygieneComputer((snapshot, days, now) -> { throw new AssertionError("the risky lists ran the hygiene analysis"); });
        SQL.clear();
        var big = service.find(BIG).orElseThrow();
        var first = service.riskyRules(big, "ANY_SOURCE", "MEMBERS", 0, "", false).body();
        assertEquals(T3.toString(), String.valueOf(((Map<?, ?>) first).get("collectedAt")), "only the newest rule-complete collection is current");
        // The policy itself and the stored snapshots of its management domain (the object join): two statements, not one per policy.
        assertTrue(documentReads(SQL) <= 2, () -> "snapshot document reads: " + documentReads(SQL));

        SQL.clear();
        service.riskyRules(service.find(BIG).orElseThrow(), "ANY_DESTINATION", "MEMBERS", 1, "OBJ", true);
        service.riskyRulesCsv(service.find(BIG).orElseThrow(), "ANY_DESTINATION", "MEMBERS", "", true);
        assertEquals(0, documentReads(SQL), "a warm read loads no snapshot document");

        // The same number of statements for 10,000 rules and for 200.
        var small = service.find(SMALL_CP).orElseThrow();
        service.riskyRules(small, "ANY_SOURCE", "MEMBERS", 0, "", false);
        SQL.clear();
        service.riskyRules(service.find(SMALL_CP).orElseThrow(), "ANY_SERVICE", "MEMBERS", 0, "", false);
        int smallStatements = SQL.size();
        SQL.clear();
        service.riskyRules(service.find(BIG).orElseThrow(), "ANY_SERVICE", "MEMBERS", 0, "", false);
        assertEquals(smallStatements, SQL.size(), () -> String.join("\n", SQL));
        assertTrue(smallStatements <= 10, () -> String.join("\n", SQL));
    }

    @Test void theAnswersAreTheOnesTheAnalysisGave() {
        for (String id : List.of(BIG, SMALL_CP, SMALL_PAN)) compare(id);
    }

    /** The former path: the permissiveness verdicts of the hygiene analysis and the points of the insight report's Broad ranking. */
    private PolicyRiskyRules.Result former(PolicyQueryService service, PolicySnapshot snapshot) {
        var hygiene = service.analysis(snapshot, 90);
        var points = new HashMap<String, Integer>();
        var ranking = PolicyBroadRisk.rank(snapshot, service.cleanupInsights(snapshot, 90).insights(),
            PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN));
        for (var ranked : ranking.byInsight().values()) if (ranked.ruleId() != null) points.merge(ranked.ruleId(), ranked.points(), Math::max);
        assertFalse(points.isEmpty(), "the estate must hold ranked rules");
        var joined = new PolicySnapshot(snapshot.metadata(), snapshot.sections(), hygiene.objects(), snapshot.failures());
        return PolicyRiskyRules.evaluate(joined, rule -> hygiene.rules().get(rule.id()).permissiveness(),
            (rule, verdict) -> points.getOrDefault(rule.id(), -1));
    }

    private void compare(String id) {
        var former = service(plain);
        var current = service(plain);
        var snapshot = former.find(id).orElseThrow();
        var expected = former(former, snapshot);
        var served = current.find(id).orElseThrow();
        @SuppressWarnings("unchecked")
        var fullMask = JSON.convertValue(PolicyPrivacy.mask(JSON.convertValue(snapshot, Map.class), "", names, ips), PolicySnapshot.class);
        for (String list : PolicyRiskyRules.LISTS) for (String state : PolicyRiskyRules.STATES) {
            var entries = expected.list(list, state);
            var body = body(current, served, list, state, 0, "", false);
            assertEquals(JSON.valueToTree(expected.counts()), body.path("lists"), id);
            assertEquals(expected.assessed(), body.path("assessed").asInt(), id);
            assertEquals(entries.size(), body.path("total").asInt(), id + " " + list + " " + state);
            assertPage(entries, 0, body);
            if (entries.size() > PolicyRiskyRules.PAGE_SIZE) {
                int last = (entries.size() - 1) / PolicyRiskyRules.PAGE_SIZE;
                assertPage(entries, last, body(current, served, list, state, last, "", false));
            }
        }
        // The whole order of one list, every page at once.
        String list = "ANY_DESTINATION";
        var csv = new String(current.riskyRulesCsv(served, list, "MEMBERS", "", false), StandardCharsets.UTF_8).split("\r\n");
        var numbers = Arrays.stream(csv).skip(1).map(line -> line.substring(0, line.indexOf(',')).replace("\"", "")).toList();
        assertEquals(expected.list(list, "MEMBERS").stream().map(e -> String.valueOf(e.rule().number())).toList(), numbers, id);
        // The text filter: the narrow AIView view matches exactly what masking the whole package matched.
        var entries = expected.list(list, "MEMBERS");
        var needles = new LinkedHashSet<String>(List.of("OBJ-HOST-1", "rule-", "grp-", "any", "17", "no-such-text"));
        for (var entry : entries.stream().limit(3).toList()) {
            var rule = fullMask.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> r.id().equals(entry.rule().id())).findFirst().orElseThrow();
            needles.add(rule.name());
            needles.add(fullMask.objects().get(rule.source().refs().get(0)).name());
        }
        for (var entry : entries.stream().filter(e -> !e.identities().isEmpty()).limit(2).toList())
            fullMask.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> r.id().equals(entry.rule().id()))
                .forEach(r -> needles.addAll(r.extras().getOrDefault("source-user", List.of())));
        for (String needle : needles) for (boolean masked : List.of(false, true)) {
            var found = PolicyRiskyRules.filter(entries, PolicyRiskyRules.Entry::rule, needle, masked ? fullMask : snapshot);
            var body = body(current, served, list, "MEMBERS", 0, needle, masked);
            assertEquals(found.size(), body.path("total").asInt(), id + " masked=" + masked);
            assertPage(found, 0, body);
        }
    }

    private static JsonNode body(PolicyQueryService service, PolicySnapshot snapshot, String list, String state, int page, String q, boolean masked) {
        return JSON.valueToTree(service.riskyRules(snapshot, list, state, page, q, masked).body());
    }

    private static void assertPage(List<PolicyRiskyRules.Entry> entries, int page, JsonNode body) {
        var rows = entries.stream().skip((long) page * PolicyRiskyRules.PAGE_SIZE).limit(PolicyRiskyRules.PAGE_SIZE).map(PolicyRiskyRules::row).toList();
        assertEquals(JSON.valueToTree(rows), body.path("rows"));
    }

    @Test void theFleetReadsTakeAFixedNumberOfStatementsAndNoSnapshotDocument() {
        var service = service(recorded);
        SQL.clear();
        JsonNode fleet = JSON.valueToTree(new PolicyInsightFleetReader(recorded, service).read("shadowed", 0, 50).body());
        assertEquals(POLICIES, fleet.path("total").asInt());
        assertEquals(T3.toString(), fleet.path("packages").get(0).path("snapshotCollectedAt").asText());
        // The five statements of the reader (PolicyInsightFleetPostgresTest) and the two threshold settings at most.
        assertTrue(SQL.size() <= 7, () -> String.join("\n", SQL));
        assertEquals(0, documentReads(SQL));

        SQL.clear();
        JsonNode summary = JSON.valueToTree(new PolicyHygieneFleetSummary(service).view());
        // One row per management domain of the estate, however many policies and rules each holds.
        assertEquals(25, summary.path("containers").size());
        assertTrue(SQL.size() <= 6, () -> String.join("\n", SQL));
        assertEquals(0, documentReads(SQL));
    }
}
