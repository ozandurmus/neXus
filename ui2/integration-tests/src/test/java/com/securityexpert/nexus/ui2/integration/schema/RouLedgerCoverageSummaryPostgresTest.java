package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageSummaryRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;

/**
 * The grouped coverage read behind the evidence readiness roll-up, on PostgreSQL 16 through the real repository: over a few hundred seeded
 * coverage rows it returns, per rule key, exactly the numbers a plain fold of the per-day rows gives (distinct COVERED days, first and last
 * day, the word of the latest day), keeps other scopes out, and returns nothing for a scope with no coverage. Synthetic values only.
 */
class RouLedgerCoverageSummaryPostgresTest {
    private static final String ACTOR = "actor-synthetic-summary";
    private static final LocalDate START = LocalDate.of(2026, 3, 1);
    private static final CoverageWord[] WORDS = CoverageWord.values();

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_ledger_summary");
        repo = new JooqRouLedgerRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    /** A deterministic word per (key, day); some keys are COVERED on most days, some never, some end on a non-COVERED word. */
    private static CoverageWord word(int key, int day) {
        if (key % 7 == 0) return CoverageWord.COUNTER_COVERED;
        if (key % 5 == 0) return WORDS[(key + day) % WORDS.length];
        return day % 4 == 3 && key % 3 == 0 ? CoverageWord.PARTIAL_GATEWAYS : CoverageWord.COVERED;
    }

    @Test
    void theGroupedReadEqualsAPlainFoldOfTheDayRows() {
        String scope = "scope-summary-1", other = "scope-summary-2";
        int keys = 40, days = 12; // 480 rows in the scope under test
        Map<String, List<CoverageRow>> expectedRows = new TreeMap<>();
        for (int day = 0; day < days; day++) {
            LocalDate date = START.plusDays(day);
            List<CoverageRow> rows = new ArrayList<>();
            for (int key = 0; key < keys; key++) {
                // Some keys have no row on some days (a gap), so first/last/latest are not just the window ends.
                if (key % 11 == 0 && day % 2 == 1) continue;
                if (key % 13 == 0 && day >= 8) continue;
                CoverageRow row = new CoverageRow("key-" + String.format("%03d", key), date, word(key, day), key % 3, SnapshotBasis.SNAPSHOT_IN_FORCE);
                rows.add(row);
                expectedRows.computeIfAbsent(row.ruleKey(), k -> new ArrayList<>()).add(row);
            }
            repo.replaceCoverage(ACTOR, scope, date, rows);
            repo.replaceCoverage(ACTOR, other, date, List.of(new CoverageRow("key-other", date, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        }

        List<CoverageSummaryRow> actual = repo.coverageSummary(scope);
        List<CoverageSummaryRow> expected = new ArrayList<>();
        for (var entry : expectedRows.entrySet()) {
            List<CoverageRow> rows = entry.getValue();
            CoverageRow latest = rows.stream().max(Comparator.comparing(CoverageRow::day)).orElseThrow();
            expected.add(new CoverageSummaryRow(entry.getKey(), (int) rows.stream().filter(r -> r.word() == CoverageWord.COVERED).map(CoverageRow::day).distinct().count(),
                rows.stream().map(CoverageRow::day).min(Comparator.naturalOrder()).orElseThrow(), latest.day(), latest.word()));
        }
        assertEquals(expected, actual, "the grouped read and the plain fold disagree");
        assertEquals(keys, actual.size());
        assertTrue(actual.stream().anyMatch(r -> r.coveredDays() == 0 && r.latestWord() == CoverageWord.COUNTER_COVERED), "a COUNTER_COVERED-only key has no covered day");
        assertTrue(actual.stream().noneMatch(r -> r.ruleKey().equals("key-other")), "another scope never leaks in");
        assertEquals(List.of(new CoverageSummaryRow("key-other", days, START, START.plusDays(days - 1), CoverageWord.COVERED)), repo.coverageSummary(other));
    }

    @Test
    void aScopeWithNoCoverageReadsAsNoRows() {
        assertEquals(List.of(), repo.coverageSummary("scope-summary-empty"));
    }
}
