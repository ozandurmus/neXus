package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.RiskyMonthSchema;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryType;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.*;
import java.util.function.Supplier;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The cost of the monthly risky rules on PostgreSQL: one write of a policy of 20,000 rules, then the reads and the export of all
 * policies with {@link #POLICIES} policies and 24 months stored. The numbers are printed (RISKY_MONTH_MEASURE); the bounds are wide
 * enough for a shared test host. Synthetic data only.
 */
class PolicyRiskyMonthScalePostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final int BIG_RULES = 20_000, POLICIES = 120, FLEET_RULES = 130_000, PER_POLICY = FLEET_RULES / POLICIES;
    static final Instant AT = Instant.parse("2026-12-20T06:00:00Z");
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll static void create() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_risky_month_scale");
        RiskyMonthSchema.apply(fixture);
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    static String id(int i) { return String.format("22222222-0000-4000-8000-%012d", i); }

    private static void save(int i, int rules) throws Exception {
        var base = PolicyRiskyRulesScalePostgresTest.snapshot(i, rules, AT, List.of());
        var m = base.metadata();
        var s = new PolicySnapshot(new PolicySnapshot.Metadata(id(i), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
            m.name(), m.collectedAt(), m.artefactRef(), m.targets()), base.sections(), base.objects(), base.failures());
        assertTrue(new PolicySnapshotRepository(tx).save(new PolicySnapshotRepository.Stored(id(i), m.collectedAt(),
            JSON.writeValueAsString(s.metadata()), JSON.writeValueAsString(s)), "synthetic-actor", "policy_collect_publish"));
    }

    private static PolicyRiskyMonthWriter writer() {
        return new PolicyRiskyMonthWriter(PolicyRiskyMonthWriter.Store.of(new PolicyRiskyMonthRepository(tx)),
            PolicyRiskyMonthWriter.Engine.of(new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32]))),
            new PolicyBackgroundLock(), Clock.fixed(AT.plusSeconds(3600), ZoneOffset.UTC));
    }

    private static void sql(String... statements) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement()) {
            s.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), set_config('app.action_id', 'policy_collect_publish', false)");
            for (String statement : statements) s.execute(statement);
        }
    }

    private static long number(String sql) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement(); ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getLong(1);
        }
    }

    private static long bytes() throws SQLException {
        return number("select pg_total_relation_size('policy_risky_month') + pg_total_relation_size('policy_risky_month_rule')");
    }

    /** Time, bytes allocated by this thread and the peak of the heap pools while {@code work} runs. */
    private static <T> T measured(String what, Supplier<T> work) {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        System.gc();
        var pools = ManagementFactory.getMemoryPoolMXBeans().stream().filter(p -> p.getType() == MemoryType.HEAP).toList();
        pools.forEach(p -> p.resetPeakUsage());
        long before = pools.stream().mapToLong(p -> p.getUsage().getUsed()).sum();
        long allocated = threads.getCurrentThreadAllocatedBytes(), start = System.nanoTime();
        T result = work.get();
        long millis = (System.nanoTime() - start) / 1_000_000;
        allocated = threads.getCurrentThreadAllocatedBytes() - allocated;
        long peak = pools.stream().mapToLong(p -> p.getPeakUsage().getUsed()).sum();
        say(what + " ms=" + millis + " allocatedMB=" + allocated / 1_048_576 + " heapBeforeMB=" + before / 1_048_576 + " heapPeakMB=" + peak / 1_048_576);
        return result;
    }

    private static void say(String line) { System.err.println("RISKY_MONTH_MEASURE " + line); }

    @Test void oneWriteAndTheReadsOfTwoYears() throws Exception {
        save(0, BIG_RULES);
        var first = writer();
        assertEquals(PolicyRiskyMonthWriter.Outcome.WRITTEN, measured("write-20000-rules-cold", first::runOnce));
        long stored = number("select count(*) from policy_risky_month_rule");
        long size = bytes();
        say("write-20000-rules rowsStored=" + stored + " risky=" + number("select sum(risky) from policy_risky_month") + " bytes=" + size
            + " bytesPerRow=" + size / Math.max(1, stored));
        assertTrue(stored > 0 && stored <= BIG_RULES);
        // The same again with the snapshot already in the cache: a second month, so the row is written anew.
        sql("delete from policy_risky_month");
        assertEquals(PolicyRiskyMonthWriter.Outcome.WRITTEN, measured("write-20000-rules-warm", first::runOnce));

        // 120 policies of 130,000 rules in all, 24 months: one real policy of the average size, copied.
        sql("delete from policy_snapshot");
        save(1, PER_POLICY);
        assertEquals(PolicyRiskyMonthWriter.Outcome.WRITTEN, writer().runOnce());
        for (int i = 2; i <= POLICIES; i++) save(i, 4);
        long perPolicy = number("select count(*) from policy_risky_month_rule");
        sql("create temporary table m as select * from policy_risky_month",
            "create temporary table mr as select * from policy_risky_month_rule",
            "delete from policy_risky_month",
            "insert into policy_risky_month select s.policy_id, (date '2026-12-01' - make_interval(months => g))::date, m.collected_at - make_interval(months => g), "
                + "m.basis, m.definition_version, m.assessed, m.not_assessed, m.risky, m.not_evaluable, m.any_source, m.any_destination, m.any_service, "
                + "m.any_all, m.broad_access, m.high_risk_service, now() from m, policy_snapshot s, generate_series(0, 23) g",
            // Every seventh rule missing in the even months, every tenth in the odd ones: each month has rules that came in and went out.
            "insert into policy_risky_month_rule select s.policy_id, (date '2026-12-01' - make_interval(months => g))::date, mr.match_key, mr.rule_key, "
                + "mr.rule_id, mr.rule_uid, mr.rule_number, mr.rule_name, mr.section_name, mr.marks, mr.unknown_marks, mr.source_names, mr.source_kinds, "
                + "mr.destination_names, mr.destination_kinds, mr.service_names, mr.service_kinds, mr.source_more, mr.destination_more, mr.service_more, "
                + "mr.negated_cells from mr, policy_snapshot s, generate_series(0, 23) g where mr.rule_number % (case when g % 2 = 0 then 10 else 7 end) <> 0",
            "analyze policy_risky_month", "analyze policy_risky_month_rule");
        long rows = number("select count(*) from policy_risky_month_rule");
        long total = bytes();
        say("fleet policies=" + POLICIES + " months=24 rulesPerPolicy=" + PER_POLICY + " ruleRowsPerPolicyMonth=" + perPolicy + " ruleRows=" + rows
            + " totalMB=" + total / 1_048_576 + " bytesPerMonthMB=" + total / 24 / 1_048_576);

        var repository = new PolicyRiskyMonthRepository(tx);
        var reader = new PolicyRiskyMonthReader(repository, JSON);
        var month = YearMonth.of(2026, 12);
        reader.overview(month, true, List.of());
        var overview = measured("read-overview", () -> reader.overview(month, true, List.of()));
        assertEquals(POLICIES, ((List<?>) overview.get("policies")).size());
        reader.rules(month, id(1));
        var rules = measured("read-rules-one-policy", () -> reader.rules(month, id(1)));
        assertFalse(((List<?>) rules.get("rules")).isEmpty());
        byte[] file = measured("export-all-policies", () -> PolicyRiskyMonthXlsx.workbook(reader.overview(month, true, List.of()),
            policy -> reader.rules(month, policy), true, PolicyRiskyMonthXlsx.RULE_ROW_LIMIT));
        say("export-all-policies fileKB=" + file.length / 1024);
        assertTrue(file.length > 0);
    }
}
