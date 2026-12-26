package com.securityexpert.nexus.ui2.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;

/**
 * {@code RULE_CHANGE_JOBS_CONTRACT} section 2: only the module {@code change} may use the two rule change clients
 * (packages {@code worker.rulechange.pan} and {@code worker.rulechange.cp}, classes named {@code *RuleChangeClient}).
 */
class RuleChangeModuleFenceTest {

    private static final String MODULE = "..worker.rulechange..";

    private static JavaClasses classes;

    @BeforeAll
    static void importClasses() {
        classes = Ui2ArchitectureTest.productionClasses();
        assertTrue(classes.stream().anyMatch(c -> c.getPackageName().endsWith(".worker.rulechange")),
                "the rule change module is on the classpath");
    }

    @Test
    void onlyTheChangeModuleUsesTheRuleChangeClients() {
        DescribedPredicate<JavaClass> client = DescribedPredicate.describe("a rule change client",
                c -> c.getPackageName().contains(".worker.rulechange.pan")
                        || c.getPackageName().contains(".worker.rulechange.cp")
                        || c.getSimpleName().endsWith("RuleChangeClient"));
        noClasses().that().resideOutsideOfPackage(MODULE)
                .should().dependOnClassesThat(client)
                .check(classes);
    }

    @Test
    void onlyTheProcessEntryPointStartsTheChangeModule() {
        noClasses().that().resideOutsideOfPackage(MODULE).and().doNotHaveSimpleName("Ui2WorkerMain")
                .should().dependOnClassesThat().resideInAPackage(MODULE)
                .check(classes);
    }

    @Test
    void aRuleChangeClientSourceLivesOnlyInTheChangeGradleModule() throws IOException {
        Path ui2 = ui2Root();
        List<String> outside;
        try (Stream<Path> files = Files.walk(ui2)) {
            outside = files.filter(p -> p.getFileName().toString().endsWith("RuleChangeClient.java"))
                    .map(p -> ui2.relativize(p).toString())
                    .filter(p -> !p.startsWith("worker-change/src/main/") && !p.contains("/build/"))
                    .toList();
        }
        assertEquals(List.of(), outside);
    }

    @Test
    void theJobModuleMappingIsTheEarlierOnePlusTheChangeBranch() throws IOException {
        Path migrations = ui2Root().resolve("service/src/main/resources/db/migration");
        String before = caseBody(Files.readString(migrations.resolve("V459__cisco_router_regular_read.sql")));
        Path migration;
        try (Stream<Path> files = Files.list(migrations)) {
            // Found by name: the ship may renumber a lane's migration.
            migration = files.filter(p -> p.getFileName().toString()
                    .endsWith("__rule_change_program_and_switches.sql")).findFirst().orElseThrow();
        }
        String after = caseBody(Files.readString(migration));
        assertFalse(before.contains("rule_change"));
        assertEquals(before.replace(" ELSE NULL END",
                " WHEN capability IN ('rule_change_pan','rule_change_cp') THEN 'change' ELSE NULL END"), after);
    }

    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    private static String caseBody(String sql) {
        Matcher matcher = Pattern.compile("FUNCTION ui2_job_module\\(capability TEXT\\).*?SELECT CASE(.*?)\\$\\$",
                Pattern.DOTALL).matcher(sql);
        assertTrue(matcher.find(), "ui2_job_module definition not found");
        return matcher.group(1).replaceAll("\\s+", " ").strip();
    }
}
