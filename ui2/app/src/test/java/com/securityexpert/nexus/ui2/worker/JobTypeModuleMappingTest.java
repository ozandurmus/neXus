package com.securityexpert.nexus.ui2.worker;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;
import com.securityexpert.nexus.ui2.worker.confirm.WorkerClaimLoop;
import com.securityexpert.nexus.ui2.worker.packetanalysis.PacketAnalysisClaimLoop;

/**
 * Every job type a worker claims has a module in the {@code ui2_job_module} of V462 (V459's mapping plus the two rule change types) (module independence phase 2 step 5, C-3). A type that maps
 * to NULL is refused by the claim fence trigger (V128) and can never be claimed; the four support bundle types were that until V363. No database
 * here: the definition is read from V363 (named explicitly), so a type added to a claim list and not to the mapping fails before a ship.
 * {@code JobModuleMappingIntegrationTest} proves the same against a real server.
 */
class JobTypeModuleMappingTest {

    private static final Pattern BODY = Pattern.compile("FUNCTION ui2_job_module\\(capability TEXT\\).*?SELECT CASE(.*?)\\$\\$",
            Pattern.DOTALL);
    private static final Pattern QUOTED = Pattern.compile("'([a-z0-9_]+)'");

    @Test
    void everyClaimableJobTypeIsMappedToAModule() throws IOException {
        Set<String> mapped = mappedTypes(definingMigrationText());
        List<String> registry = new ArrayList<>(WorkerClaimLoop.allCapabilityIds());
        registry.addAll(PacketAnalysisClaimLoop.CLAIMS);
        registry.add(ScriptExecutionJob.CAPABILITY);
        registry.addAll(com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeJob.CAPABILITIES);
        List<String> unmapped = new ArrayList<>();
        for (String type : new TreeSet<>(registry)) {
            if (!mapped.contains(type)) {
                unmapped.add(type);
            }
        }
        assertEquals(List.of(), unmapped, "job type(s) a worker claims but ui2_job_module maps to NULL: the claim fence refuses them. "
                + "Add them to the mapping in a new migration (a barrier-release one: it replaces the function)");
        assertTrue(registry.size() >= 50, "the registry was read: " + registry.size());
    }

    @Test
    void theFourSupportBundleTypesAreMappedSinceTheRefreshMigration() throws IOException {
        Set<String> mapped = mappedTypes(definingMigrationText());
        for (String type : List.of("cp_support_bundle", "pan_support_bundle", "asa_support_bundle", "fgt_support_bundle")) {
            assertTrue(mapped.contains(type), type);
            assertTrue(WorkerClaimLoop.allCapabilityIds().contains(type), type + " is in the general claim list");
        }
    }

    private static Set<String> mappedTypes(String sql) {
        Matcher body = BODY.matcher(sql);
        assertTrue(body.find(), "ui2_job_module definition not found");
        Set<String> types = new TreeSet<>();
        Matcher quoted = QUOTED.matcher(body.group(1));
        while (quoted.find()) {
            types.add(quoted.group(1));
        }
        // The module names the branches return are quoted too; they are not job types and never appear in a claim list.
        types.removeAll(Set.of("policy", "backup", "inventory", "failover", "diagnostics", "configuration", "packet_analysis", "script_runner", "change"));
        return types;
    }

    /** The refresh migration that last replaced {@code ui2_job_module}; a later replacement must move this name on purpose (and its tests with it). */
    private static final String DEFINING_MIGRATION = "V462__rule_change_program_and_switches.sql";

    private static String definingMigrationText() throws IOException {
        Path dir = Paths.get(System.getProperty("user.dir")).getParent().resolve("service/src/main/resources/db/migration");
        String definition = read(dir.resolve(DEFINING_MIGRATION));
        assertTrue(definition.contains("CREATE OR REPLACE FUNCTION ui2_job_module"), DEFINING_MIGRATION + " defines ui2_job_module");
        return definition;
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
