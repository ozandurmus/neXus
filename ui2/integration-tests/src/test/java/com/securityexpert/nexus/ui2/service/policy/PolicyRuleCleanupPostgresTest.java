package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Kind;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Period;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.jooq.DSLContext;
import org.jooq.ExecuteContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.impl.DefaultExecuteListener;
import org.jooq.impl.DefaultExecuteListenerProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The Rule cleanup report over history written by the real capture trigger on PostgreSQL, and its database calls at
 * about 40,000 disabled rules in 120 policies. Synthetic data only.
 */
class PolicyRuleCleanupPostgresTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant T0 = Instant.parse("2026-12-01T06:00:00Z"), T1 = Instant.parse("2026-12-10T06:00:00Z"),
            T2 = Instant.parse("2026-12-12T06:00:00Z"), T3 = Instant.parse("2026-12-25T06:00:00Z");
    private static final Instant NOW = Instant.parse("2027-01-01T09:00:00Z");
    private static final Period PERIOD = new Period(Instant.parse("2026-12-04T21:00:00Z"), Instant.parse("2026-12-20T21:00:00Z"));
    private static final String CP = "cleanup-cp", PAN = "cleanup-pan";
    private static final int SCALE_POLICIES = 120, SCALE_RULES = 400, SCALE_DISABLED = 334;

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary transactions;
    private static PolicyRuleCleanupService service;

    private static Rule rule(String id, int number, boolean enabled, Map<String, List<String>> extras) {
        return new Rule(id, "uid-" + id, number, "RULE-" + id, enabled, new Cell(List.of("h1"), false), new Cell(List.of("h2"), false),
                new Cell(List.of("any"), false), new Cell(List.of(), false), "Accept", "Log", "note " + id, extras);
    }
    private static Rule rule(String id, boolean enabled) { return rule(id, 1, enabled, Map.of()); }

    private static void save(String id, String vendor, Instant at, List<Rule> rules, List<Rule> nat) throws Exception {
        var objects = new LinkedHashMap<String, PolicyObject>();
        for (String[] o : new String[][] {{"any", "ANY", "any"}, {"h1", "OBJ-HOST-1", "host"}, {"h2", "OBJ-HOST-2", "host"}})
            objects.put(o[0], new PolicyObject(o[0], o[1], o[2], List.of(), List.of(), "RESOLVED"));
        var sections = new ArrayList<Section>();
        sections.add(new Section("s1", "Network", "CP".equals(vendor) ? "CP access layer" : "Pre rules", null, rules));
        if (!nat.isEmpty()) sections.add(new Section("s2", "NAT", "CP NAT rulebase", null, nat));
        var metadata = new PolicySnapshot.Metadata(id, "mgr-cleanup", "MGR-BRAVO-01", vendor, "dom-cleanup", "DOM-TANGO", "POL-" + id,
                at.toString(), "artefact-" + id, List.of());
        var snapshot = new PolicySnapshot(metadata, sections, objects, List.of());
        assertTrue(new PolicySnapshotRepository(transactions).save(new PolicySnapshotRepository.Stored(id, at.toString(),
                JSON.writeValueAsString(metadata), JSON.writeValueAsString(snapshot)), "synthetic-actor", "policy_collect_publish"));
    }

    @BeforeAll static void create() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_rule_cleanup");
        transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        service = new PolicyRuleCleanupService(transactions, new PolicyChangesService(transactions, JSON, names, ips), JSON);

        // The change stamp Check Point gives: the time of the change, not of the read.
        var stamped = Map.of("last-modified", List.of("2026-12-09T10:00:00+03:00"), "last-modifier", List.of("synthetic-admin"));
        var nat = List.of(rule("nat", true));
        save(CP, "CP", T0, List.of(rule("dis", true), rule("again", true), rule("old", false), rule("del", true), rule("disdel", true),
                rule("olddisdel", false), rule("keep", true)), nat);
        save(CP, "CP", T1, List.of(rule("dis", 1, false, stamped), rule("again", false), rule("old", false), rule("disdel", false),
                rule("olddisdel", false), rule("keep", true), rule("tmp", true), rule("newoff", false)), List.of(rule("nat", false)));
        var last = List.of(rule("dis", 1, false, stamped), rule("again", true), rule("old", true), rule("keep", true), rule("newoff", false));
        save(CP, "CP", T2, last, List.of(rule("nat", false)));
        save(CP, "CP", T3, last, List.of(rule("nat", false)));
        save(PAN, "PAN", T0, List.of(rule("pan-off", true), rule("pan-keep", true)), List.of());
        save(PAN, "PAN", T1, List.of(rule("pan-off", false), rule("pan-keep", true)), List.of());
    }

    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private static Map<?, ?> row(Map<String, Object> body, String key, String value) {
        for (Object item : (List<?>) body.get(body.containsKey("rows") ? "rows" : "policies"))
            if (value.equals(((Map<?, ?>) item).get(key))) return (Map<?, ?>) item;
        throw new AssertionError(value + " not listed in " + body);
    }

    @Test void theSummaryCountsTheNetStateAgainstTheRulesAtTheStart() {
        var body = service.summary(service.load(PERIOD, List.of(CP), NOW));
        var cp = row(body, "policyId", CP);
        assertEquals(1L, cp.get("disabled"), body.toString());
        assertEquals(4L, cp.get("deleted"));
        assertEquals(2L, cp.get("enabledAgain"));
        assertEquals(7, cp.get("rulesAtStart"), "NAT left out, additions and removals undone");
        assertEquals(57.1, cp.get("share"));
        assertEquals(14.3, cp.get("disabledShare"));
        assertEquals(42.9, cp.get("deletedShare"));
        assertNull(cp.get("reason"));
        assertEquals(T3.toString(), cp.get("lastReadAt"));
    }

    @Test void theRulesCarryBothTimeSourcesAndTheValuesOfDeletedRules() {
        var body = service.rules(service.load(PERIOD, List.of(), NOW), null, 0);
        var dis = row(body, "ruleId", "dis");
        assertEquals("CHANGE", dis.get("atSource"));
        assertEquals("2026-12-09T07:00:00Z", Instant.parse((String) dis.get("at")).toString());
        assertEquals("synthetic-admin", dis.get("by"));
        assertEquals("uid-dis", dis.get("uid"));
        assertEquals(List.of("OBJ-HOST-1"), ((Map<?, ?>) dis.get("source")).get("names"));
        var pan = row(body, "ruleId", "pan-off");
        assertEquals("READ", pan.get("atSource"));
        assertEquals(T1.toString(), pan.get("at"));
        assertEquals(T0.toString(), pan.get("previousReadAt"));
        var del = row(body, "ruleId", "del");
        assertEquals("RULE-del", del.get("name"));
        assertEquals("note del", del.get("comment"));
        assertEquals(List.of("OBJ-HOST-2"), ((Map<?, ?>) del.get("destination")).get("names"));
        assertEquals(false, del.get("disabledBefore"));
        var disdel = row(body, "ruleId", "disdel");
        assertEquals(true, disdel.get("disabledBefore"));
        assertEquals(T1.toString(), disdel.get("disabledSince"));
        var older = row(body, "ruleId", "olddisdel");
        assertEquals(true, older.get("disabledBefore"));
        assertNull(older.get("disabledSince"));
        assertEquals(true, row(body, "ruleId", "tmp").get("createdInPeriod"));
        assertEquals(Map.of("DISABLED", 2L, "DELETED", 4L, "ENABLED_AGAIN", 2L), body.get("counts"));
        assertEquals(8, body.get("total"));
    }

    @Test void aPeriodBeforeTheHistoryOrAfterTheLastReadSaysSo() {
        var early = service.load(new Period(Instant.parse("2026-11-01T00:00:00Z"), PERIOD.to()), List.of(CP), NOW);
        var row = row(service.summary(early), "policyId", CP);
        assertEquals("HISTORY_STARTS_LATER", row.get("reason"));
        assertNull(row.get("rulesAtStart"));
        assertNull(row.get("share"));
        assertEquals(T0.toString(), row.get("historyFrom"));
        assertTrue(early.policies().get(0).count(Kind.DISABLED) > 0, "changes are still listed");

        var late = row(service.summary(service.load(PERIOD, List.of(PAN), NOW)), "policyId", PAN);
        assertEquals("NOT_READ_SINCE", late.get("reason"));
        assertThrows(NoSuchElementException.class, () -> service.load(PERIOD, List.of("cleanup-none"), NOW));
    }

    @Test void fortyThousandDisabledRulesInHundredAndTwentyPolicies() throws Exception {
        for (int p = 0; p < SCALE_POLICIES; p++) {
            var before = new ArrayList<Rule>();
            var after = new ArrayList<Rule>();
            for (int r = 1; r <= SCALE_RULES; r++) {
                before.add(rule("p" + p + "-" + r, r, true, Map.of()));
                after.add(rule("p" + p + "-" + r, r, r > SCALE_DISABLED, Map.of()));
            }
            String id = String.format("scale-%03d", p);
            save(id, p % 2 == 0 ? "CP" : "PAN", T0, before, List.of());
            save(id, p % 2 == 0 ? "CP" : "PAN", T2, after, List.of());
        }
        var calls = new AtomicInteger();
        var counting = counting(transactions, calls);
        var counted = new PolicyRuleCleanupService(counting, new PolicyChangesService(counting, JSON,
                new TopologyNamePseudonymizer(new byte[32]), new SubnetPreservingIpMasker(new byte[32])), JSON);
        var report = counted.load(PERIOD, List.of(), NOW);
        var summary = counted.summary(report);
        assertTrue(((Number) ((Map<?, ?>) summary.get("totals")).get("disabled")).intValue() >= SCALE_POLICIES * SCALE_DISABLED);

        // A page asks the database the same number of times however many rules it holds.
        var one = counted.load(PERIOD, List.of(PAN), NOW);
        calls.set(0);
        assertEquals(1, ((List<?>) counted.rules(one, Kind.DISABLED, 0).get("rows")).size());
        assertEquals(3, calls.get(), "page of 1 rule: current rules, previous reads, actor links");
        calls.set(0);
        var first = counted.rules(report, Kind.DISABLED, 0);
        assertEquals(100, ((List<?>) first.get("rows")).size());
        assertEquals(3, calls.get(), "page 0 of 100 rules");
        calls.set(0);
        var later = counted.rules(report, Kind.DISABLED, 300);
        assertEquals(100, ((List<?>) later.get("rows")).size());
        assertEquals(3, calls.get(), "page 300 of 100 rules");
        assertNotEquals(first.get("rows"), later.get("rows"));

        var byId = new HashMap<String, PolicyRuleCleanupService.Policy>();
        report.policies().forEach(policy -> byId.put(policy.info().policyId(), policy));
        var sheets = new AtomicInteger();
        byte[] file = PolicyRuleCleanupXlsx.workbook(summary, report.policies().stream().map(x -> x.info().policyId()).toList(),
                PolicyRuleCleanupService.listed(report, null).size(), id -> {
                    var listed = PolicyRuleCleanupService.listed(byId.get(id), null);
                    calls.set(0);
                    var rows = counted.details(listed).stream().map(PolicyRuleCleanupXlsx::row).toList();
                    assertTrue(calls.get() <= 6, id + ": " + calls.get() + " database calls for " + listed.size() + " rules");
                    sheets.incrementAndGet();
                    return rows;
                });
        assertTrue(file.length > 0);
        assertTrue(sheets.get() >= SCALE_POLICIES, "sheets " + sheets.get());
    }

    /** Counts the statements sent through the boundary. */
    private static TransactionBoundary counting(TransactionBoundary boundary, AtomicInteger calls) {
        var listener = new DefaultExecuteListener() {
            @Override public void executeStart(ExecuteContext context) { calls.incrementAndGet(); }
        };
        return new TransactionBoundary() {
            @Override public <T> T inTransaction(Function<DSLContext, T> work) {
                return boundary.inTransaction(db -> work.apply(db.configuration().derive(new DefaultExecuteListenerProvider(listener)).dsl()));
            }
        };
    }
}
