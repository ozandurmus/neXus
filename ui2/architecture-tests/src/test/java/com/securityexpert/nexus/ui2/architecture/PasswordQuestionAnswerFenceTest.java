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
 * Answering the SSH password question is approved for the F5 BIG-IP SSH jobs: the measurement, the enrolment confirm
 * and the regular read (F5_REGULAR_READ_CONTRACT_2026_12_25.md), and for the Cisco router command trial
 * (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md). No other production code may ask for the opt-in, so every other
 * vendor path logs in as before.
 */
class PasswordQuestionAnswerFenceTest {
    private static final Path UI2 = Path.of(System.getProperty("user.dir")).getParent();

    @Test
    void onlyTheF5SshJobsAndTheRouterTrialAskForTheOptIn() throws IOException {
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
        // The router trial, the router confirm and read, the F5 measurement, and the executor the F5 confirm and read share.
        // All four refuse a changed host key in either stored trust mode (the measurement since it may run on an enrolled unit).
        String refusing = "Ui2WorkerMain.java: readOnlySsh.refusingChangedHostKey().withPasswordQuestionAnswer(), gateRegistry,";
        assertEquals(List.of(refusing, refusing, refusing, refusing), uses);
    }
}
