package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Proves section 4 of the PO run sheet (docs/design/P1_COUNTS_ONLY_RUN_SHEET_2026_11_26.md, DRAFT) against the schema
 * the migrations build (V250, V253): the aggregate SQL is read from the sheet itself, not copied here, so the sheet
 * cannot drift from what is tested. Automated validation only: the PO run on live data stays open (AGENTS.md,
 * automated validation is not real-environment validation). Synthetic data only; nothing here reads a live row.
 */
class RunSheetAsaConfigRelationAggregateTest {

    private static final String SHEET = "../../docs/design/P1_COUNTS_ONLY_RUN_SHEET_2026_11_26.md";
    private static final List<String> RESULT_COLUMNS = List.of("rows_total", "rows_match", "rows_mismatch",
            "rows_not_evaluable", "sum_lines_differing", "sum_lines_equal_by_mask", "rows_equal_by_mask_gt_0",
            "rows_match_zero_diff_mask_gt_0", "newest_derived_at");

    private static Ui2PostgresFixture fixture;
    private static String sectionFour;
    private static String sql;
    private static List<String> tableRows;
    private static String deviceId;
    private static int seeded;

    @BeforeAll
    static void migrateAndReadSheet() throws SQLException, IOException {
        sectionFour = readSectionFour();
        sql = extractSingleSqlBlock(sectionFour);
        tableRows = readResultTableRows(sectionFour);
        fixture = Ui2PostgresFixture.createAndMigrate("run_sheet_asa_relation");
        try (Connection app = fixture.appConnection()) {
            deviceId = Ui2Rows.insertDevice(app, Ui2Rows.insertCredentialReference(app), "ENROLLED");
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    /** V253 emptied the table; every scenario starts from a fresh table state. */
    @BeforeEach
    void emptyTable() throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement()) {
            s.execute("DELETE FROM asa_config_relation");
            assertEquals(0, rowCount(db));
        }
    }

    // ---- reading the sheet ------------------------------------------------------------------------------------------

    private static String readSectionFour() throws IOException {
        Path path = Path.of(SHEET);
        if (!Files.isRegularFile(path)) {
            throw new AssertionError("the PO run sheet is missing at " + path.toAbsolutePath().normalize()
                    + " (resolved from the module directory); this test reads its section 4 and cannot run without it");
        }
        String text = Files.readString(path, StandardCharsets.UTF_8);
        int start = text.indexOf("\n## 4.");
        int end = text.indexOf("\n## 5.");
        assertTrue(start >= 0, "the run sheet has no '## 4.' section");
        assertTrue(end > start, "the run sheet has no '## 5.' section after section 4");
        return text.substring(start, end);
    }

    private static String extractSingleSqlBlock(String section) {
        Matcher blocks = Pattern.compile("```sql\\R(.*?)```", Pattern.DOTALL).matcher(section);
        List<String> found = new ArrayList<>();
        while (blocks.find()) found.add(blocks.group(1).strip());
        assertEquals(1, found.size(), "section 4 must hold exactly one fenced sql block");
        return found.get(0);
    }

    private static List<String> readResultTableRows(String section) {
        int heading = section.indexOf("### How to read the result");
        assertTrue(heading >= 0, "section 4 has no 'How to read the result' subsection");
        int next = section.indexOf("\n### ", heading + 1);
        String body = next < 0 ? section.substring(heading) : section.substring(heading, next);
        List<String> rows = new ArrayList<>();
        for (String line : body.split("\\R")) {
            String t = line.strip();
            if (!t.startsWith("|") || t.replace("|", "").replace("-", "").replace(" ", "").isEmpty()) continue;
            rows.add(t.substring(1).split("\\|", 2)[0].strip());
        }
        assertFalse(rows.isEmpty());
        rows.remove(0); // header row
        return rows;
    }

    // ---- static properties of the sheet's SQL ---------------------------------------------------------------------

    @Test
    void sheetSqlIsReadOnlyByConstructionAndNeverSelectsIdentifyingColumns() {
        String upper = sql.toUpperCase();
        assertTrue(upper.startsWith("BEGIN TRANSACTION READ ONLY"), "must open a read-only transaction");
        assertTrue(upper.stripTrailing().replaceAll(";$", "").endsWith("ROLLBACK"), "must end with ROLLBACK");
        for (String word : List.of("INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP", "ALTER")) {
            assertFalse(Pattern.compile("\\b" + word + "\\b", Pattern.CASE_INSENSITIVE).matcher(sql).find(),
                    "the sheet's SQL must not contain " + word);
        }
        for (String column : List.of("artefact_id", "device_id", "differing_keywords")) {
            assertFalse(Pattern.compile("\\b" + column + "\\b", Pattern.CASE_INSENSITIVE).matcher(sql).find(),
                    "the sheet says it never selects " + column);
        }
    }

    @Test
    void readingTableHasExactlyFourRowsEachWithAScenario() {
        // A fifth outcome added to the sheet must come with a seeded scenario here.
        assertEquals(4, tableRows.size(), "rows of 'How to read the result': " + tableRows);
    }

    // ---- execution on the migrated schema ---------------------------------------------------------------------------

    /** Scenario 0. Table row 4: first-column text "rows_total = 0 or rows_not_evaluable > 0" (the empty half). */
    @Test
    void emptyTableReadsZeroAndNullNewest() throws SQLException {
        Result r = runSheet();
        assertEquals(new Expected(0, 0, 0, 0, 0, 0, 0, 0, null), r.asExpected());
        assertEquals(4, classify(r));
    }

    /**
     * Scenario 1. Table row 1: first-column text "rows_total > 0, rows_not_evaluable = 0, and
     * rows_match_zero_diff_mask_gt_0 > 0" (the mask token was seen and accepted).
     */
    @Test
    void matchRowsWithMaskAndZeroDifferencesReadAsMaskAssumptionWitnessed() throws SQLException {
        Instant newest = Instant.parse("2026-11-29T01:30:00Z");
        seed("MATCH", 120, 0, 3, Instant.parse("2026-11-27T01:30:00Z"));
        seed("MATCH", 90, 0, 1, newest);
        seed("MATCH", 60, 0, 0, Instant.parse("2026-11-28T01:30:00Z"));
        Result r = runSheet();
        assertEquals(new Expected(3, 3, 0, 0, 0, 4, 2, 2, newest), r.asExpected());
        assertEquals(1, classify(r));
    }

    /**
     * Scenario 2a. Table row 2: first-column text "rows_match > 0, all MATCH rows have lines_equal_by_mask = 0, and
     * rows_mismatch = 0" (no masked key present in the startup reads).
     */
    @Test
    void matchRowsAllAtZeroMaskAndNoMismatchReadAsNeitherContradictedNorWitnessed() throws SQLException {
        Instant newest = Instant.parse("2026-11-28T02:00:00Z");
        seed("MATCH", 50, 0, 0, Instant.parse("2026-11-26T02:00:00Z"));
        seed("MATCH", 70, 0, 0, newest);
        Result r = runSheet();
        assertEquals(new Expected(2, 2, 0, 0, 0, 0, 0, 0, newest), r.asExpected());
        assertEquals(2, classify(r));
    }

    /**
     * Scenario 2b. Table row 3: first-column text "MATCH rows all have lines_equal_by_mask = 0 while rows_mismatch > 0"
     * (unsaved running changes, or a mask token that differs from the assumed one).
     */
    @Test
    void mismatchRowsNextToZeroMaskMatchRowsReadAsStableDifferencePopulation() throws SQLException {
        Instant newest = Instant.parse("2026-11-29T02:15:00Z");
        seed("MATCH", 50, 0, 0, Instant.parse("2026-11-27T02:15:00Z"));
        seed("MATCH", 55, 0, 0, Instant.parse("2026-11-28T02:15:00Z"));
        seed("MISMATCH", 200, 4, 0, Instant.parse("2026-11-28T02:16:00Z"));
        seed("MISMATCH", 210, 6, 0, newest);
        Result r = runSheet();
        assertEquals(new Expected(4, 2, 2, 0, 10, 0, 0, 0, newest), r.asExpected());
        assertEquals(3, classify(r));
    }

    /** Scenario 3. Table row 4: first-column text "rows_total = 0 or rows_not_evaluable > 0" (the not-evaluable half). */
    @Test
    void notEvaluableRowReadsAsBackupOrParserInvestigation() throws SQLException {
        Instant when = Instant.parse("2026-11-29T01:45:00Z");
        seed("NOT_EVALUABLE", 0, 0, 0, when);
        Result r = runSheet();
        assertEquals(new Expected(1, 0, 0, 1, 0, 0, 0, 0, when), r.asExpected());
        assertEquals(4, classify(r));
    }

    /** Not-evaluable next to otherwise clean MATCH rows still falls under table row 4, never under row 1. */
    @Test
    void notEvaluableOutranksAWitnessedMask() throws SQLException {
        Instant newest = Instant.parse("2026-11-29T03:00:00Z");
        seed("MATCH", 100, 0, 2, Instant.parse("2026-11-28T03:00:00Z"));
        seed("NOT_EVALUABLE", 0, 0, 0, newest);
        Result r = runSheet();
        assertEquals(new Expected(2, 1, 0, 1, 0, 2, 1, 1, newest), r.asExpected());
        assertEquals(4, classify(r));
    }

    // ---- the transaction is read only and leaves nothing -----------------------------------------------------------

    @Test
    void sheetTransactionIsReadOnlyAndLeavesNothing() throws SQLException {
        seed("MATCH", 10, 0, 1, Instant.parse("2026-11-29T01:00:00Z"));
        try (Connection db = fixture.migrateConnection()) {
            long before = rowCount(db);
            runSheetOn(db);
            assertEquals(before, rowCount(db), "row count changed by the sheet's SQL");
            try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery("SHOW transaction_read_only")) {
                assertTrue(rs.next());
                assertEquals("off", rs.getString(1), "the sheet left its read-only transaction open");
            }

            // A write attempted inside the sheet's own leading statement is refused.
            String opening = sql.substring(0, sql.indexOf(';')).strip();
            assertEquals("BEGIN TRANSACTION READ ONLY", opening.toUpperCase());
            try (Statement s = db.createStatement()) {
                s.execute(opening);
                SQLException refused = assertThrows(SQLException.class, () -> s.execute(
                        "INSERT INTO asa_config_relation (artefact_id, device_id, relation, lines_compared, "
                                + "lines_differing, lines_equal_by_mask) VALUES ('synthetic-write-attempt', '"
                                + deviceId + "', 'MATCH', 1, 0, 0)"));
                assertEquals("25006", refused.getSQLState());
                s.execute("ROLLBACK");
            }
            assertEquals(before, rowCount(db));
        }
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------

    private static void seed(String relation, int compared, int differing, int equalByMask, Instant derivedAt)
            throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement s = db.createStatement()) {
            s.execute("INSERT INTO asa_config_relation (artefact_id, device_id, relation, lines_compared, "
                    + "lines_differing, lines_equal_by_mask, derived_at) VALUES ('synthetic-artefact-" + (++seeded)
                    + "', '" + deviceId + "', '" + relation + "', " + compared + ", " + differing + ", " + equalByMask
                    + ", '" + derivedAt + "'::timestamptz)");
        }
    }

    private static long rowCount(Connection db) throws SQLException {
        try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery("SELECT count(*) FROM asa_config_relation")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private record Expected(long total, long match, long mismatch, long notEvaluable, long sumDiffering,
            long sumEqualByMask, long equalByMaskGt0, long matchZeroDiffMaskGt0, Instant newest) {}

    private static final class Result {
        final Map<String, Object> values = new LinkedHashMap<>();

        long n(String column) { return (Long) values.get(column); }

        Expected asExpected() {
            return new Expected(n("rows_total"), n("rows_match"), n("rows_mismatch"), n("rows_not_evaluable"),
                    n("sum_lines_differing"), n("sum_lines_equal_by_mask"), n("rows_equal_by_mask_gt_0"),
                    n("rows_match_zero_diff_mask_gt_0"), (Instant) values.get("newest_derived_at"));
        }
    }

    private static Result runSheet() throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            return runSheetOn(db);
        }
    }

    /** Executes the sheet's text exactly as pasted into psql: all statements, one result set among them. */
    private static Result runSheetOn(Connection db) throws SQLException {
        Result result = null;
        try (Statement s = db.createStatement()) {
            boolean isResultSet = s.execute(sql);
            while (true) {
                if (isResultSet) {
                    assertNull(result, "the sheet's SQL must return exactly one result set");
                    try (ResultSet rs = s.getResultSet()) {
                        ResultSetMetaData md = rs.getMetaData();
                        List<String> labels = new ArrayList<>();
                        for (int i = 1; i <= md.getColumnCount(); i++) labels.add(md.getColumnLabel(i));
                        assertEquals(RESULT_COLUMNS, labels, "result columns of the sheet's SQL");
                        assertTrue(rs.next());
                        result = new Result();
                        for (String column : RESULT_COLUMNS) {
                            if ("newest_derived_at".equals(column)) {
                                OffsetDateTime t = rs.getObject(column, OffsetDateTime.class);
                                result.values.put(column, t == null ? null : t.toInstant());
                            } else {
                                result.values.put(column, rs.getLong(column));
                            }
                        }
                        assertFalse(rs.next(), "the aggregate must return one row");
                    }
                } else if (s.getUpdateCount() == -1) {
                    break;
                }
                isResultSet = s.getMoreResults();
            }
        }
        assertTrue(result != null, "the sheet's SQL returned no result set");
        return result;
    }

    /**
     * Maps a result to the row (1 to 4) of the sheet's "How to read the result" table, in the table's own order of
     * precedence: rows_total = 0 or rows_not_evaluable > 0 first. Rows 2 and 3 read "all MATCH rows have
     * lines_equal_by_mask = 0"; the aggregate carries that only as rows_equal_by_mask_gt_0 = 0 (it counts every
     * relation), which the scenarios here satisfy because their MISMATCH rows carry no mask.
     */
    private static int classify(Result r) {
        if (r.n("rows_total") == 0 || r.n("rows_not_evaluable") > 0) return 4;
        if (r.n("rows_match_zero_diff_mask_gt_0") > 0) return 1;
        if (r.n("rows_match") > 0 && r.n("rows_equal_by_mask_gt_0") == 0 && r.n("rows_mismatch") == 0) return 2;
        if (r.n("rows_mismatch") > 0 && r.n("rows_equal_by_mask_gt_0") == 0) return 3;
        return 0;
    }
}
