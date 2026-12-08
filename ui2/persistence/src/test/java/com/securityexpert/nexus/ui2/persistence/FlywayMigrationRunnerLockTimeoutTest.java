package com.securityexpert.nexus.ui2.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;

/** Ship failure class 40: the migration connection must carry a lock timeout. */
class FlywayMigrationRunnerLockTimeoutTest {

    @Test
    void migrationConnectionSetsALockTimeout() {
        FlywayMigrationRunner runner = new FlywayMigrationRunner(
                "jdbc:postgresql://localhost/none", Path.of("u"), Path.of("p"), "classpath:db/migration");

        assertEquals("SET lock_timeout = '120s'", FlywayMigrationRunner.MIGRATION_INIT_SQL);
        assertEquals("SET lock_timeout = '120s'", runner.configuration("u", "p").getInitSql());
    }
}
