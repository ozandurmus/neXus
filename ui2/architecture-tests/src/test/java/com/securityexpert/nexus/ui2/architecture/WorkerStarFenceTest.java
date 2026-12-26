package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/**
 * The worker Gradle graph is a star (module independence phase 2, step 3, PO decision D6 2026-12-07): every
 * {@code worker-<unit>} depends on {@code worker-core} and on no other {@code worker-<unit>}, so a change in one unit
 * selects that unit's tests, {@code app} and the architecture tests only. A class two units both need belongs in
 * {@code worker-core} (same package name); a unit that needs another unit's code is a coupling to remove, not an edge to add.
 *
 * <p>The units are read from {@code settings.gradle.kts} (every included project named {@code worker-*} but
 * {@code worker-core}), so a new unit is fenced the day it is included. The check reads each unit's build file for every
 * {@code project(":worker-...")} reference, in any configuration (api, implementation, test, test fixtures), because the
 * pre-ship scope tool ({@code tools/delivery/pretest_scope.py}) selects dependents from exactly those references.</p>
 */
class WorkerStarFenceTest {

    private static final Path UI2 = Paths.get(System.getProperty("user.dir")).getParent();
    private static final String CORE = "worker-core";
    private static final Pattern INCLUDED = Pattern.compile("\"(worker-[a-z0-9-]+)\"");
    private static final Pattern PROJECT_REF = Pattern.compile("project\\(\"?:(worker[a-z0-9-]*)\"?\\)");

    private static List<String> units() throws IOException {
        String settings = Files.readString(UI2.resolve("settings.gradle.kts")).replaceAll("//[^\\n]*", "");
        Matcher block = Pattern.compile("include\\((.*?)\\)", Pattern.DOTALL).matcher(settings);
        assertTrue(block.find(), "settings.gradle.kts has no include block");
        List<String> units = new ArrayList<>();
        Matcher included = INCLUDED.matcher(block.group(1));
        while (included.find()) {
            if (!included.group(1).equals(CORE)) {
                units.add(included.group(1));
            }
        }
        return units;
    }

    @Test
    void theWorkerUnitsAreTheOnesTheBuildIncludes() throws IOException {
        // A rename or a removal must reach this test on purpose: the known units, in the order of the build.
        assertEquals(List.of("worker-backup", "worker-compliance", "worker-configuration", "worker-devices", "worker-policy",
                "worker-change", "worker-operations"), units());
    }

    @Test
    void noWorkerUnitDependsOnAnotherWorkerUnit() throws IOException {
        for (String unit : units()) {
            String build = Files.readString(UI2.resolve(unit).resolve("build.gradle.kts")).replaceAll("//[^\\n]*", "");
            TreeSet<String> workers = new TreeSet<>();
            Matcher ref = PROJECT_REF.matcher(build);
            while (ref.find()) {
                workers.add(ref.group(1));
            }
            assertTrue(workers.contains(CORE), unit + " must depend on " + CORE);
            workers.remove(CORE);
            assertTrue(workers.isEmpty(), unit + " depends on the worker unit(s) " + workers
                    + ": move what it needs into " + CORE + " (same package) instead; the worker Gradle graph is a star");
        }
    }

    @Test
    void workerCoreDependsOnNoWorkerUnit() throws IOException {
        String build = Files.readString(UI2.resolve(CORE).resolve("build.gradle.kts")).replaceAll("//[^\\n]*", "");
        Matcher ref = PROJECT_REF.matcher(build);
        assertFalse(ref.find(), CORE + " must not depend on a worker unit: " + (ref.hitEnd() ? "" : ref.group(1)));
    }

    @Test
    void onlyTheCompositionRootAndTheTestModulesListMoreThanOneWorkerUnit() throws IOException {
        // The boot jar (app), the compatibility aggregate (worker) and the architecture tests see every unit by design.
        List<String> listsUnits = new ArrayList<>();
        for (String module : List.of("platform-core", "persistence", "capability-registry", "job-engine", "ldap-adapter", "service",
                "scheduler", "cli", "sanitizer", "packet-analysis", "integration-tests")) {
            String build = Files.readString(UI2.resolve(module).resolve("build.gradle.kts")).replaceAll("//[^\\n]*", "");
            if (PROJECT_REF.matcher(build).find()) {
                listsUnits.add(module);
            }
        }
        assertTrue(listsUnits.isEmpty(), "no non-worker module depends on a worker module: " + listsUnits);
    }
}
