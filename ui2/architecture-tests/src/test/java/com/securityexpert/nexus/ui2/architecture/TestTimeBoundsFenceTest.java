package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Ship failure class 12 (2026-12-02): a test that asserts a fixed time bound flips under CPU contention. Every time
 * bound in a Java test goes through {@code TestTimeouts.scaled(..)} / {@code @ScaledTimeout} (ui2/test-support), which
 * multiplies it by {@code -Dui2.test.timeScale}. A raw JUnit timeout in a test source file is refused here.
 */
class TestTimeBoundsFenceTest {

    private static final String OWN_NAME = "TestTimeBoundsFenceTest.java";
    // Built from parts so this file never matches its own patterns.
    private static final Pattern RAW_ANNOTATION = Pattern.compile("@" + "Timeout\\b|import org\\.junit\\.jupiter\\.api\\." + "Timeout;");
    private static final Pattern UNSCALED_ASSERT = Pattern.compile("assert" + "Timeout(?:Preemptively)?\\(\\s*(?!TestTimeouts\\.)");

    @Test
    void everyTestTimeBoundIsScaled() throws IOException {
        Path ui2 = Paths.get(System.getProperty("user.dir")).getParent();
        List<String> violations = new ArrayList<>();
        try (Stream<Path> modules = Files.list(ui2)) {
            for (Path module : (Iterable<Path>) modules::iterator) {
                Path tests = module.resolve("src").resolve("test").resolve("java");
                if (!Files.isDirectory(tests)) {
                    continue;
                }
                try (Stream<Path> files = Files.walk(tests)) {
                    for (Path file : (Iterable<Path>) files.filter(p -> p.toString().endsWith(".java"))::iterator) {
                        if (file.getFileName().toString().equals(OWN_NAME)) {
                            continue;
                        }
                        String[] lines = Files.readString(file).split("\n", -1);
                        for (int i = 0; i < lines.length; i++) {
                            if (RAW_ANNOTATION.matcher(lines[i]).find() || UNSCALED_ASSERT.matcher(lines[i]).find()) {
                                violations.add(ui2.relativize(file) + ":" + (i + 1));
                            }
                        }
                    }
                }
            }
        }
        assertTrue(violations.isEmpty(), "a fixed test time bound must use TestTimeouts.scaled(..) or @ScaledTimeout "
                + "(ui2/test-support, ship failure class 12); raw bounds at: " + violations);
    }
}
