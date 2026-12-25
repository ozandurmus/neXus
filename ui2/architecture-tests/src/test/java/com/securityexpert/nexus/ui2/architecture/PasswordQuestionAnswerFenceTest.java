package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Answering the SSH password question is approved for the F5 BIG-IP SSH measurement only: no other production code may
 * ask for the opt-in, so every other vendor path logs in as before.
 */
class PasswordQuestionAnswerFenceTest {
    private static final Path UI2 = Path.of(System.getProperty("user.dir")).getParent();

    @Test
    void onlyTheF5SshMeasurementAsksForTheOptIn() throws IOException {
        List<String> uses = new ArrayList<>();
        try (Stream<Path> modules = Files.list(UI2)) {
            for (Path module : modules.filter(path -> Files.isDirectory(path.resolve("src/main"))).toList()) {
                try (Stream<Path> files = Files.walk(module.resolve("src/main"))) {
                    for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                        for (String line : Files.readAllLines(file)) {
                            String code = line.strip();
                            if (code.contains(".withPasswordQuestionAnswer(") && !code.startsWith("*")
                                    && !code.startsWith("/")) {
                                uses.add(file.getFileName() + ": " + code);
                            }
                        }
                    }
                }
            }
        }
        assertEquals(List.of("Ui2WorkerMain.java: leaseRepository, attemptRepository, deviceRepository, "
                + "readOnlySsh.withPasswordQuestionAnswer(), gateRegistry,"), uses);
    }
}
