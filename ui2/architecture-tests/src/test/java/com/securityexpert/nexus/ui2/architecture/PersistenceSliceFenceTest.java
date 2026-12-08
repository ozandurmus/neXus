package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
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
 * The persistence Gradle graph is a core with slices (module independence phase 2, step 4b, PO decision D5 2026-12-07):
 * {@code persistence} is the shared core (transaction boundary, Flyway runner, the shared packages) and every
 * {@code persistence-<unit>} slice depends on the core and on no other slice, so a change in one unit's persistence selects
 * that slice's tests, the modules that use it and the architecture tests only. A class two slices both need belongs in the
 * core (same package name); a slice that needs another slice's code is a coupling to remove, not an edge to add.
 *
 * <p>The slices are read from {@code settings.gradle.kts} (every included project named {@code persistence-*}), so a new
 * slice is fenced the day it is included. Each build file is read for every {@code project(":...")} reference, in any
 * configuration, because the pre-ship scope tool ({@code tools/delivery/pretest_scope.py}) selects dependents from exactly
 * those references. The Flyway migrations are not here: they stay in one sequence under the service module.</p>
 */
class PersistenceSliceFenceTest {

    private static final Path UI2 = Paths.get(System.getProperty("user.dir")).getParent();
    private static final String CORE = "persistence";
    private static final Pattern INCLUDED = Pattern.compile("\"(persistence-[a-z0-9-]+)\"");
    private static final Pattern PROJECT_REF = Pattern.compile("project\\(\"?:([a-z0-9-]+)\"?\\)");
    private static final String MAIN_ROOT = "src/main/java/com/securityexpert/nexus/ui2/persistence";
    /** The shared contract modules: they must not depend on a slice, or every slice change would select them and all their dependents. */
    private static final List<String> CONTRACT_MODULES = List.of("platform-core", "capability-registry", "job-engine",
            "scheduler", "worker-core");
    /** Packages the core keeps a few contract classes of while the slice owns the rest (same package name, two modules). */
    private static final Set<String> PACKAGES_SHARED_WITH_CORE = Set.of("discovery", "device/configuration");

    private static List<String> slices() throws IOException {
        String settings = Files.readString(UI2.resolve("settings.gradle.kts")).replaceAll("//[^\\n]*", "");
        Matcher block = Pattern.compile("include\\((.*?)\\)", Pattern.DOTALL).matcher(settings);
        assertTrue(block.find(), "settings.gradle.kts has no include block");
        List<String> slices = new ArrayList<>();
        Matcher included = INCLUDED.matcher(block.group(1));
        while (included.find()) {
            slices.add(included.group(1));
        }
        return slices;
    }

    private static TreeSet<String> projectRefs(String module) throws IOException {
        String build = Files.readString(UI2.resolve(module).resolve("build.gradle.kts")).replaceAll("//[^\\n]*", "");
        TreeSet<String> refs = new TreeSet<>();
        Matcher ref = PROJECT_REF.matcher(build);
        while (ref.find()) {
            refs.add(ref.group(1));
        }
        return refs;
    }

    @Test
    void theSlicesAreTheOnesTheBuildIncludes() throws IOException {
        // A rename or a removal must reach this test on purpose: the known slices, in the order of the build.
        assertEquals(List.of("persistence-policy", "persistence-devices", "persistence-configuration", "persistence-failover",
                "persistence-diagnostics", "persistence-script", "persistence-platform"), slices());
    }

    @Test
    void everySliceDependsOnTheCoreAndOnNoOtherModule() throws IOException {
        for (String slice : slices()) {
            assertEquals(Set.of(CORE), projectRefs(slice), slice + " may depend on " + CORE + " only: move what it needs from"
                    + " another slice into " + CORE + " (same package) instead; the persistence Gradle graph is a core with slices");
        }
    }

    @Test
    void theCoreDependsOnNoSlice() throws IOException {
        TreeSet<String> refs = projectRefs(CORE);
        refs.retainAll(slices());
        assertTrue(refs.isEmpty(), CORE + " must not depend on a slice: " + refs);
    }

    @Test
    void theSharedContractModulesDependOnNoSlice() throws IOException {
        for (String module : CONTRACT_MODULES) {
            TreeSet<String> refs = projectRefs(module);
            refs.retainAll(slices());
            assertTrue(refs.isEmpty(), module + " is a shared contract module and must not depend on the slice(s) " + refs
                    + ": move the class it needs into " + CORE + " (same package)");
        }
    }

    @Test
    void aPackageBelongsToOneSliceAndTheCoreSharesOnlyTheNamedOnes() throws IOException {
        Map<String, TreeSet<String>> owners = new TreeMap<>();
        List<String> modules = new ArrayList<>(slices());
        modules.add(CORE);
        for (String module : modules) {
            Path root = UI2.resolve(module).resolve(MAIN_ROOT);
            assertTrue(Files.isDirectory(root), module + " has no main sources under " + MAIN_ROOT);
            try (Stream<Path> files = Files.walk(root)) {
                files.filter(path -> path.toString().endsWith(".java")).forEach(path -> {
                    String pkg = root.relativize(path.getParent()).toString().replace('\\', '/');
                    owners.computeIfAbsent(pkg, key -> new TreeSet<>()).add(module);
                });
            }
        }
        for (Map.Entry<String, TreeSet<String>> entry : owners.entrySet()) {
            TreeSet<String> sliceOwners = new TreeSet<>(entry.getValue());
            sliceOwners.remove(CORE);
            assertTrue(sliceOwners.size() <= 1, "package persistence/" + entry.getKey() + " is split across the slices " + sliceOwners);
            if (entry.getValue().contains(CORE) && !sliceOwners.isEmpty()) {
                assertTrue(PACKAGES_SHARED_WITH_CORE.contains(entry.getKey()), "package persistence/" + entry.getKey()
                        + " is in " + CORE + " and in " + sliceOwners + ": only " + PACKAGES_SHARED_WITH_CORE + " may be");
            }
        }
    }
}
