package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Per-module database role grants must not fall behind the schema again (module independence phase 2 step 5, V363). V242 and V261 granted
 * the module roles the tables up to V252; 65 tables created by V256..V362 were then granted only by their own migrations, one role at a
 * time, so a role created later never got them. Since V363 every table created from {@link #FIRST_VERSION} on carries one decision in
 * {@code module-role-grants/table-ownership.tsv}: owned by a unit (with the module roles that hold it), shared, or UNKNOWN (no module role).
 * This test fails for a table created by a migration, a pending {@code V_NEXT} placeholder included, that has no row there, and for a row
 * that names no table, and it keeps the file in step with the grant rows of V363.
 *
 * <p>The grants themselves are proved against a real server by {@code DatabaseRoleGrantMatrixIntegrationTest} (every table is covered by some
 * module role or declared schema-owner-only); this fence needs no database and runs on every ship.</p>
 */
class ModuleRoleGrantDecisionFenceTest {

    /** The first migration whose tables the per-module grants must cover (V242 and V261 covered the earlier ones). */
    static final int FIRST_VERSION = 253;
    /** The migration that refreshed ui2_apply_module_role_grants() for V253 and later (V363 when written; found by name, the ship may renumber). */
    static final String REFRESH_NAME_SUFFIX = "__module_role_grants_since_v253_and_support_bundle_module.sql";

    /** The units of ui2/MODULE_MAP.yaml that own persistence (failover and diagnostics separate, D2). */
    static final Set<String> UNITS = Set.of("policy", "devices", "configuration", "compliance", "backup", "failover", "diagnostics",
            "script", "packet-analysis", "reporting", "platform-shared");
    static final Set<String> STATUSES = Set.of("OWNED", "SHARED", "UNKNOWN");
    static final Set<String> ROLES = Set.of("service", "policy", "packet_analysis", "backup", "inventory", "diagnostics", "failover",
            "configuration", "compliance", "scheduler", "worker_general");

    private static final Pattern FILE = Pattern.compile("V(\\d+)__.*\\.sql");
    private static final Pattern CREATE_TABLE = Pattern.compile(
            "(?im)^\\s*create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(?:public\\.)?([a-z0-9_]+)");
    private static final Pattern GRANT_ROW = Pattern.compile("\\('([a-z0-9_]+)',\\s*'([a-z_]+)',\\s*'([SIUD]+)'\\)");

    record Decision(String table, String unit, String status, Set<String> roles) {
    }

    // ---------------------------------------------------------------- the repository fence

    @Test
    void everyTableCreatedSinceV253HasOneGrantDecisionAndEveryDecisionNamesATable() throws IOException {
        Set<String> created = tablesCreatedSince(FIRST_VERSION);
        Set<String> decided = decisions().keySet();
        assertEquals(List.of(), undecided(created, decided),
                "table(s) created by a migration from V" + FIRST_VERSION + " on have no grant decision: add one row per table to "
                        + "ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv (owning unit, status OWNED, SHARED or "
                        + "UNKNOWN, the module roles that hold it) and grant it in the migration or the next refresh of "
                        + "ui2_apply_module_role_grants()");
        assertEquals(List.of(), undecided(decided, created), "decision row(s) that name no table created from V" + FIRST_VERSION);
        assertTrue(created.size() >= 65, "the 65 tables of V256..V362 must be found: " + created.size());
    }

    @Test
    void unitStatusAndRolesAreClosedVocabularies() throws IOException {
        List<String> problems = new ArrayList<>();
        for (Decision d : decisions().values()) {
            if (!UNITS.contains(d.unit())) {
                problems.add(d.table() + ": unit " + d.unit() + " is not a unit of ui2/MODULE_MAP.yaml");
            }
            if (!STATUSES.contains(d.status())) {
                problems.add(d.table() + ": status " + d.status());
            }
            if (!ROLES.containsAll(d.roles())) {
                problems.add(d.table() + ": unknown module role in " + d.roles());
            }
            if (d.status().equals("UNKNOWN") && !d.roles().isEmpty()) {
                problems.add(d.table() + ": an UNKNOWN table must be granted to no module role");
            }
            if (!d.status().equals("UNKNOWN") && d.roles().isEmpty()) {
                problems.add(d.table() + ": an " + d.status() + " table needs at least one module role (else mark it UNKNOWN)");
            }
        }
        assertEquals(List.of(), problems);
    }

    @Test
    void theDecisionFileMatchesTheGrantRowsOfTheRefreshMigration() throws IOException {
        Map<String, Set<String>> granted = new TreeMap<>();
        String sql = Files.readString(refreshMigration());
        int refreshVersion = refreshVersion();
        for (String line : sql.split("\n")) {
            if (line.stripLeading().startsWith("--")) {
                continue;
            }
            Matcher row = GRANT_ROW.matcher(line);
            while (row.find()) {
                granted.computeIfAbsent(row.group(1), k -> new TreeSet<>()).add(row.group(2));
            }
        }
        List<String> problems = new ArrayList<>();
        for (Decision d : decisions().values()) {
            if (!tablesCreatedUpTo(refreshVersion).contains(d.table())) {
                continue; // a table created after the refresh is granted by its own migration or the next refresh
            }
            Set<String> actual = granted.getOrDefault(d.table(), Set.of());
            if (!new TreeSet<>(d.roles()).equals(new TreeSet<>(actual))) {
                problems.add(d.table() + ": decision file says " + new TreeSet<>(d.roles()) + ", V" + refreshVersion + " grants "
                        + new TreeSet<>(actual));
            }
        }
        assertEquals(List.of(), problems);
    }

    // ---------------------------------------------------------------- the checker is really detecting

    @Test
    void aTableWithoutADecisionIsReported() {
        assertEquals(List.of("brand_new_table"), undecided(Set.of("a", "brand_new_table"), Set.of("a", "b")));
        assertEquals(List.of(), undecided(Set.of("a"), Set.of("a", "b")));
    }

    @Test
    void createTableStatementsAreFoundInTheUsualForms() {
        String sql = "-- CREATE TABLE commented_out (x int);\nCREATE TABLE IF NOT EXISTS public.one (x int);\n"
                + "  create unlogged table two(x int);\nCREATE INDEX not_a_table ON one(x);\nDROP TABLE IF EXISTS three;\n";
        assertEquals(Set.of("one", "two"), createdTables(sql));
    }

    @Test
    void rowsMayStandInAnyOrderAndASecondRowForATableIsReported() {
        String header = "table\tunit\tstatus\troles\tnote";
        String one = "one\tpolicy\tOWNED\tservice\t";
        String two = "two\tdevices\tOWNED\tservice\t";
        assertEquals(parse(List.of(header, one, two)), parse(List.of(header, two, one)));
        for (String again : List.of(one, "one\tdevices\tSHARED\tbackup\t")) {
            AssertionError error = assertThrows(AssertionError.class, () -> parse(List.of(header, one, two, again)));
            assertTrue(error.getMessage().contains("two decisions for one"), error.getMessage());
        }
    }

    // ---------------------------------------------------------------- helpers

    static List<String> undecided(Set<String> have, Set<String> decided) {
        List<String> missing = new ArrayList<>();
        for (String table : new TreeSet<>(have)) {
            if (!decided.contains(table)) {
                missing.add(table);
            }
        }
        return missing;
    }

    static Set<String> createdTables(String sql) {
        StringBuilder code = new StringBuilder();
        for (String line : sql.split("\n")) {
            if (!line.stripLeading().startsWith("--")) {
                code.append(line).append('\n');
            }
        }
        Set<String> tables = new TreeSet<>();
        Matcher m = CREATE_TABLE.matcher(code);
        while (m.find()) {
            tables.add(m.group(1));
        }
        return tables;
    }

    private static Set<String> tablesCreatedSince(int first) throws IOException {
        Set<String> tables = new TreeSet<>();
        for (Map.Entry<Integer, Path> entry : migrations().entrySet()) {
            if (entry.getKey() >= first) {
                tables.addAll(createdTables(Files.readString(entry.getValue())));
            }
        }
        // A lane's V_NEXT placeholder is numbered at ship merge time, above everything: its tables need a decision too.
        try (Stream<Path> stream = Files.list(migrationDirectory())) {
            for (Path placeholder : (Iterable<Path>) stream.filter(p -> p.getFileName().toString().startsWith("V_NEXT")).sorted()::iterator) {
                tables.addAll(createdTables(Files.readString(placeholder)));
            }
        }
        return tables;
    }

    private static Set<String> tablesCreatedUpTo(int last) throws IOException {
        Set<String> tables = new TreeSet<>();
        for (Map.Entry<Integer, Path> entry : migrations().entrySet()) {
            if (entry.getKey() >= FIRST_VERSION && entry.getKey() <= last) {
                tables.addAll(createdTables(Files.readString(entry.getValue())));
            }
        }
        return tables;
    }

    private static Path refreshMigration() throws IOException {
        for (Path file : migrations().values()) {
            if (file.getFileName().toString().endsWith(REFRESH_NAME_SUFFIX)) {
                return file;
            }
        }
        throw new AssertionError("the refresh migration *" + REFRESH_NAME_SUFFIX + " must exist");
    }

    private static int refreshVersion() throws IOException {
        Matcher m = FILE.matcher(refreshMigration().getFileName().toString());
        assertTrue(m.matches());
        return Integer.parseInt(m.group(1));
    }

    private static Map<String, Decision> decisions() throws IOException {
        Path file = Paths.get(System.getProperty("user.dir")).resolve("src/test/resources/module-role-grants/table-ownership.tsv");
        return parse(Files.readAllLines(file));
    }

    /** One decision per table, in any row order (the file is merged with {@code merge=union}); a second row for a table fails. */
    private static Map<String, Decision> parse(List<String> lines) {
        Map<String, Decision> decisions = new LinkedHashMap<>();
        boolean header = true;
        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            if (header) {
                assertEquals("table\tunit\tstatus\troles\tnote", line, "header row of table-ownership.tsv");
                header = false;
                continue;
            }
            String[] cell = line.split("\t", -1);
            assertTrue(cell.length >= 4, "decision row needs table, unit, status and roles: " + line);
            Set<String> roles = new TreeSet<>();
            for (String role : cell[3].split(",")) {
                if (!role.isBlank()) {
                    roles.add(role.strip());
                }
            }
            assertTrue(decisions.put(cell[0], new Decision(cell[0], cell[1], cell[2], roles)) == null, "two decisions for " + cell[0]);
        }
        assertFalse(decisions.isEmpty());
        return decisions;
    }

    private static Path migrationDirectory() {
        return Paths.get(System.getProperty("user.dir")).getParent().resolve("service/src/main/resources/db/migration");
    }

    private static Map<Integer, Path> migrations() throws IOException {
        Map<Integer, Path> result = new TreeMap<>();
        try (Stream<Path> stream = Files.list(migrationDirectory())) {
            for (Path path : (Iterable<Path>) stream::iterator) {
                Matcher m = FILE.matcher(path.getFileName().toString());
                if (m.matches()) {
                    result.put(Integer.parseInt(m.group(1)), path);
                }
            }
        }
        return result;
    }
}
