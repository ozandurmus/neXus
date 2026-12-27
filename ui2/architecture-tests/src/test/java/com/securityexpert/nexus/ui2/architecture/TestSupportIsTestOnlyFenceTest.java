package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * A ship deploys no workload for a change under ui2/test-support (tools/delivery, D20261227-53). That holds only while
 * the directory reaches no runtime image: it is no Gradle project, and the one build file line that uses it adds it to
 * the test source sets. Any other mention in a build file (a main source set, a project dependency, an include) is
 * refused here.
 */
class TestSupportIsTestOnlyFenceTest {

    private static final String NAME = "test-support";
    private static final String TEST_SOURCE_SET_LINE = "build.gradle.kts: "
            + "extensions.getByType<SourceSetContainer>()[\"test\"].java.srcDir(rootProject.file(\"test-support/java\"))";
    private static final Set<String> SKIPPED_DIRECTORIES =
            Set.of("build", "node_modules", ".gradle", ".gradle-home", "frontend");

    @Test
    void onlyTheTestSourceSetsUseTestSupport() throws IOException {
        Path ui2 = Paths.get(System.getProperty("user.dir")).getParent();
        List<Path> buildFiles = new ArrayList<>();
        collectBuildFiles(ui2, buildFiles);
        List<String> mentions = new ArrayList<>();
        for (Path file : buildFiles) {
            for (String line : Files.readAllLines(file)) {
                String text = line.strip();
                if (text.contains(NAME) && !text.startsWith("//") && !text.startsWith("*") && !text.startsWith("/*")) {
                    mentions.add(ui2.relativize(file).toString() + ": " + text);
                }
            }
        }
        assertEquals(List.of(TEST_SOURCE_SET_LINE), mentions,
                "ui2/test-support may be used by test source sets only; a ship deploys nothing for a change there");
        assertFalse(buildFiles.stream().anyMatch(file -> file.startsWith(ui2.resolve(NAME))),
                "ui2/test-support must not become a Gradle project");
    }

    private static void collectBuildFiles(Path directory, List<Path> found) throws IOException {
        try (Stream<Path> entries = Files.list(directory)) {
            for (Path entry : (Iterable<Path>) entries::iterator) {
                String name = entry.getFileName().toString();
                if (Files.isDirectory(entry)) {
                    if (!SKIPPED_DIRECTORIES.contains(name)) {
                        collectBuildFiles(entry, found);
                    }
                } else if (name.endsWith(".gradle.kts") || name.endsWith(".gradle")) {
                    found.add(entry);
                }
            }
        }
    }
}
