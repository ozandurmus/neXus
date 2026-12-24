package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * V401: {@code devices.declared_name} is presentation only, never an identity or a join key (AGENTS.md identity law;
 * "presentation identity != security identity"). This fence holds the column to the few places that store it, show it and mask
 * it: a new reader -- a join, a deduplication, a lookup by name -- fails here and has to be reviewed against the identity law
 * before it is added to {@link #PERMITTED}.
 */
class DeclaredNameIdentityFenceTest {

    private static final Path UI2 = Path.of(System.getProperty("user.dir")).getParent();

    /** Main-source files that may name the column, each for one reason. */
    private static final Set<String> PERMITTED = Set.of(
            // the one write: the device row's own INSERT (registerDraft)
            "persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceRepository.java",
            // the read port: by device ID or every named row; never a WHERE on the name
            "persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/DeviceDeclaredNameRepository.java",
            "persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceDeclaredNameRepository.java",
            // batch registration: the refusal codes of a malformed name (declared_name_*)
            "service/src/main/java/com/securityexpert/nexus/ui2/service/device/DeviceAddBatchService.java",
            // the registry list/detail body keys
            "service/src/main/java/com/securityexpert/nexus/ui2/service/device/DeviceRegistrationController.java",
            // the aiview projection masks it like a hostname
            "service/src/main/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdvice.java",
            // the Generic Devices warning mail names the device with it (presentation only, masked like a hostname;
            // never a join or a WHERE on the name)
            "service/src/main/java/com/securityexpert/nexus/ui2/service/notification/NotificationMailRouter.java",
            // the migration that adds and classifies it
            "service/src/main/resources/db/migration/V401__devices_declared_name.sql");

    @Test
    void onlyTheStoreTheBatchPathTheRegistryAndTheMaskNameTheDeclaredNameColumn() throws IOException {
        Set<String> found = new TreeSet<>();
        List<Path> modules;
        try (Stream<Path> children = Files.list(UI2)) {
            modules = children.filter(child -> Files.isDirectory(child.resolve("src/main"))).toList();
        }
        assertTrue(modules.size() > 5, "the ui2 Gradle modules were found -- not vacuous");
        for (Path module : modules) {
            try (Stream<Path> files = Files.walk(module.resolve("src/main"))) {
                for (Path file : files.filter(Files::isRegularFile).toList()) {
                    String name = file.getFileName().toString();
                    if ((name.endsWith(".java") || name.endsWith(".sql")) && Files.readString(file).contains("declared_name")) {
                        found.add(UI2.relativize(file).toString().replace('\\', '/'));
                    }
                }
            }
        }
        assertEquals(new TreeSet<>(PERMITTED), found,
                "devices.declared_name is presentation only (V401): a new reader must be reviewed against the identity law");
    }

    @Test
    void theStoreNeverSelectsOrJoinsOnTheName() throws IOException {
        String store = Files.readString(UI2.resolve(
                "persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceDeclaredNameRepository.java"));
        for (String forbidden : List.of("where declared_name =", "and declared_name =", "or declared_name =", " join ",
                "lower(declared_name", "declared_name in (", "declared_name like", "order by declared_name", "update devices")) {
            assertTrue(!store.toLowerCase(java.util.Locale.ROOT).contains(forbidden),
                    "the declared-name store must not filter or join on the name: " + forbidden);
        }
        // The device repository names the two columns once each, in registerDraft's INSERT column list, and nowhere else.
        String devices = Files.readString(UI2.resolve(
                "persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/device/JooqDeviceRepository.java"));
        assertEquals(2, devices.split("declared_name", -1).length - 1, "declared_name in JooqDeviceRepository: the INSERT only");
        assertTrue(devices.contains("peer_follow_outcome, declared_name, declared_name_source) "));
    }
}
