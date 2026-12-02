package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Migration numbers are assigned at ship merge time (module independence review step 4,
 * {@code docs/design/MIGRATION_NUMBER_AT_MERGE_2026_12_02.md}). A lane commits
 * {@code V_NEXT__<module>_<name>.sql}; the ship's merge step renames it to the next free {@code V<n>__} before any
 * test runs. Flyway ignores a {@code V_NEXT} file, so one that reached main would silently never be applied: such a
 * file is allowed only on a {@code lane/} or {@code fix/} branch, never on main or a ship batch branch, and its name
 * must be well formed. When the branch cannot be determined the placeholder is refused (fail closed).
 *
 * <p>The branch comes from {@code NEXUS_BRANCH}, then {@code GITHUB_REF_NAME}, then {@code git rev-parse}.</p>
 */
class MigrationPlaceholderFenceTest {

    static final Pattern PLACEHOLDER = Pattern.compile("V_NEXT__[a-z][a-z0-9]*_[a-z0-9][a-z0-9_]*\\.sql");

    @Test
    void placeholdersExistOnlyOnLaneBranchesAndAreWellFormed() throws IOException {
        Path dir = Paths.get(System.getProperty("user.dir")).getParent()
                .resolve("service/src/main/resources/db/migration");
        List<String> names;
        try (Stream<Path> stream = Files.list(dir)) {
            names = stream.map(path -> path.getFileName().toString()).sorted().toList();
        }
        List<String> found = names.stream().filter(n -> n.startsWith("V_NEXT")).toList();
        String branch = found.isEmpty() ? "" : currentBranch();
        List<String> findings = findings(names, branch);
        System.out.println("migration placeholder fence: " + found.size() + " V_NEXT file(s)"
                + (found.isEmpty() ? "" : " on branch '" + branch + "'"));
        assertTrue(findings.isEmpty(), String.join("\n", findings));
    }

    // ---------------------------------------------------------------- the checker

    static boolean laneBranch(String branch) {
        return branch != null && (branch.startsWith("lane/") || branch.startsWith("fix/"));
    }

    static List<String> findings(List<String> fileNames, String branch) {
        List<String> findings = new ArrayList<>();
        for (String name : fileNames) {
            if (!name.startsWith("V_NEXT")) {
                continue;
            }
            if (!PLACEHOLDER.matcher(name).matches()) {
                findings.add(name + ": a placeholder must be named V_NEXT__<module>_<name>.sql (lower case, "
                        + "module tag first)");
            }
            if (!laneBranch(branch)) {
                findings.add(name + ": V_NEXT is allowed only on a lane/ or fix/ branch (branch '"
                        + (branch == null || branch.isBlank() ? "unknown" : branch)
                        + "'); the ship's merge step must rename it to the next free V<n> number first");
            }
        }
        return findings;
    }

    private static String currentBranch() {
        for (String variable : new String[] {"NEXUS_BRANCH", "GITHUB_REF_NAME"}) {
            String value = System.getenv(variable);
            if (value != null && !value.isBlank()) {
                return value.strip();
            }
        }
        try {
            Process process = new ProcessBuilder("git", "rev-parse", "--abbrev-ref", "HEAD")
                    .directory(Paths.get(System.getProperty("user.dir")).toFile()).redirectErrorStream(true).start();
            String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            return process.waitFor() == 0 ? out : "";
        } catch (IOException | InterruptedException e) {
            return "";
        }
    }

    // ---------------------------------------------------------------- tests of the checker itself

    @Test
    void laneAndFixBranchesMayCarryAPlaceholder() {
        assertEquals(List.of(), findings(List.of("V1__a.sql", "V_NEXT__policy_add_thing.sql"), "lane/q-1-x"));
        assertEquals(List.of(), findings(List.of("V_NEXT__backup_add_thing.sql"), "fix/q-1-x"));
    }

    @Test
    void mainBatchDetachedAndUnknownBranchesMayNot() {
        for (String branch : new String[] {"main", "batch/D20261202-01", "HEAD", "", null, "feature/x", "lane"}) {
            List<String> found = findings(List.of("V_NEXT__policy_add_thing.sql"), branch);
            assertEquals(1, found.size(), String.valueOf(branch));
            assertTrue(found.get(0).contains("only on a lane/ or fix/ branch"), found.get(0));
        }
    }

    @Test
    void numberedMigrationsNeverTriggerTheFence() {
        assertEquals(List.of(), findings(List.of("V1__a.sql", "V291__policy_x.sql"), "main"));
    }

    @Test
    void malformedPlaceholderNamesAreRefusedEvenOnALaneBranch() {
        for (String name : new String[] {"V_NEXT__Policy_x.sql", "V_NEXT__nomodule.sql", "V_NEXT_policy_x.sql",
                "V_NEXT__policy_x.SQL", "V_NEXT__1policy_x.sql", "V_NEXT.sql"}) {
            assertFalse(PLACEHOLDER.matcher(name).matches(), name);
            assertEquals(1, findings(List.of(name), "lane/q-1-x").size(), name);
        }
        assertTrue(PLACEHOLDER.matcher("V_NEXT__policy_add_x2.sql").matches());
    }
}
