package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.function.Function;
import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.discovery.JooqManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;

class ManagementEndpointSshTrustSchemaTest {
    @Test
    void migrationIncludesAtomicUniquenessDeferredSupersessionAndNarrowAudit() throws Exception {
        Path path = Path.of("../service/src/main/resources/db/migration/V24__management_endpoint_ssh_trust.sql");
        String sql = Files.readString(path);
        assertTrue(sql.contains("CREATE UNIQUE INDEX management_endpoint_ssh_trust_active"));
        assertTrue(sql.contains("WHERE status = 'ACTIVE'"));
        assertTrue(sql.contains("DEFERRABLE INITIALLY DEFERRED"));
        assertTrue(sql.contains("trust_history_immutable"));
        assertTrue(sql.contains("SECURITY DEFINER SET search_path"));
        String projection = sql.substring(sql.indexOf("safe_after :="), sql.indexOf("INSERT INTO audit_log"));
        assertFalse(projection.contains("fingerprint_sha256"));
        assertFalse(projection.contains("management_address"));
        assertFalse(projection.contains("authorized_by"));
    }

    @Test
    void databaseAppliesMigrationAndRetainsRotationWithSanitizedAuditAndRollback() throws Exception {
        // No container or host access in this dispatch. A separately provisioned synthetic DB is required.
        assumeTrue(System.getenv("UI2_TEST_JDBC_URL") != null, "UNVERIFIED: no authorized database carrier");
        try (Ui2PostgresFixture fixture = Ui2PostgresFixture.create("c10_trust")) {
            assertTrue(fixture.runFlyway().migrations.stream().anyMatch(m -> "24".equals(m.version)));
            TransactionBoundary boundary = new TransactionBoundary() {
                public <T> T inTransaction(Function<DSLContext, T> work) {
                    try (Connection connection = fixture.appConnection()) {
                        connection.setAutoCommit(false);
                        try {
                            T result = work.apply(DSL.using(connection, SQLDialect.POSTGRES));
                            connection.commit(); return result;
                        } catch (RuntimeException | SQLException e) {
                            connection.rollback(); throw new IllegalStateException("synthetic transaction refused", e);
                        }
                    } catch (SQLException e) { throw new IllegalStateException("synthetic DB unavailable", e); }
                }
            };
            var repository = new JooqManagementEndpointSshTrustRepository(boundary);
            firstContactsAndAKeyChange(boundary, repository);
            assertTrue(repository.enroll("fixture-management", 2222, "ssh-ed25519", "0".repeat(64), "fixture-actor", Instant.EPOCH, false));
            assertFalse(repository.enroll("fixture-management", 2222, "ssh-ed25519", "1".repeat(64), "fixture-actor", Instant.EPOCH, false));
            assertTrue(repository.enroll("fixture-management", 2222, "ssh-ed25519", "1".repeat(64), "fixture-actor", Instant.EPOCH, true));
            assertEquals(java.util.Optional.of("1".repeat(64)), repository.findActiveFingerprint("fixture-management", 2222, "ssh-ed25519"));
            assertEquals(java.util.Optional.empty(), repository.findActiveFingerprint("fixture-management", 22, "ssh-ed25519"));
            assertThrows(RuntimeException.class, () -> repository.enroll("fixture-management", 2222, "ssh-ed25519", "invalid", "fixture-actor", Instant.EPOCH, true));
            assertEquals(java.util.Optional.of("1".repeat(64)), repository.findActiveFingerprint("fixture-management", 2222, "ssh-ed25519"));
            boundary.inTransaction(dsl -> {
                String own = " FROM management_endpoint_ssh_trust WHERE management_port = 2222";
                assertEquals(2, dsl.fetchOne("SELECT count(*)" + own).get(0, Integer.class));
                assertEquals(1, dsl.fetchOne("SELECT count(*)" + own + " AND status = 'ACTIVE'").get(0, Integer.class));
                var audit = dsl.fetch("SELECT before_state::text, after_state::text FROM audit_log WHERE table_name = 'management_endpoint_ssh_trust' "
                        + "AND after_state ->> 'management_port' = '2222'");
                assertEquals(3, audit.size());
                // The full stored text, not Result.toString(): jOOQ's table rendering truncates long
                // cells, which made these checks vacuous and hid the classification value.
                String stored = audit.stream().map(row -> row.get(0, String.class) + "\n" + row.get(1, String.class))
                        .collect(java.util.stream.Collectors.joining("\n"));
                assertFalse(stored.contains("fixture-management"));
                assertFalse(stored.contains("0".repeat(64)));
                assertFalse(stored.contains("1".repeat(64)));
                assertTrue(stored.contains("RE-ENROLLED"));
                return null;
            });
        }
    }

    /**
     * PO 2026-12-23: two first contacts at the same time record one key; a later key under another algorithm is observed as
     * a change (nothing is added), and accepting it adds that algorithm's pin.
     */
    private static void firstContactsAndAKeyChange(TransactionBoundary boundary, JooqManagementEndpointSshTrustRepository repository)
            throws Exception {
        var inserted = new java.util.concurrent.CountDownLatch(1);
        // The first contact inserts, then holds its commit while the second one reads (and finds nothing) and inserts.
        TransactionBoundary slowCommit = new TransactionBoundary() {
            public <T> T inTransaction(Function<DSLContext, T> work) {
                return boundary.inTransaction(dsl -> {
                    T result = work.apply(dsl);
                    inserted.countDown();
                    dsl.execute("SELECT pg_sleep(1)");
                    return result;
                });
            }
        };
        var executor = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            var first = executor.submit(() -> new JooqManagementEndpointSshTrustRepository(slowCommit)
                    .enroll("192.0.2.20", 22, "ssh-ed25519", "2".repeat(64), "system_auto_enroll", Instant.EPOCH, false));
            assertTrue(inserted.await(30, java.util.concurrent.TimeUnit.SECONDS));
            boolean second;
            try {
                second = repository.enroll("192.0.2.20", 22, "ssh-ed25519", "3".repeat(64), "system_auto_enroll", Instant.EPOCH, false);
            } catch (RuntimeException uniqueIndex) {
                second = false;
            }
            assertFalse(second, "the second first contact records nothing");
            assertTrue(first.get(30, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }
        assertEquals(java.util.Optional.of("2".repeat(64)), repository.findActiveFingerprint("192.0.2.20", 22, "ssh-ed25519"));

        var store = new SshHostKeyPolicyStore(boundary);
        store.observe("job-fixture", 1, false, "endpoint-fixture", "192.0.2.20", 22, "ssh-rsa", "4".repeat(64), "2".repeat(64));
        assertEquals(java.util.List.of("ssh-ed25519"), repository.findActiveAlgorithms("192.0.2.20", 22));
        String observation = boundary.inTransaction(dsl -> dsl.fetchOne(
                "SELECT observation_id FROM ssh_host_key_observation WHERE management_address = '192.0.2.20'").get(0, String.class));
        assertTrue(store.resolve(observation, "fixture-actor", true, value -> new JooqManagementEndpointSshTrustRepository(
                value.transaction()).enroll(value.address(), value.port(), value.algorithm(), value.fingerprint(), "fixture-actor",
                        value.seenAt(), !value.newAlgorithm())));
        assertEquals(java.util.Optional.of("4".repeat(64)), repository.findActiveFingerprint("192.0.2.20", 22, "ssh-rsa"));
    }
}
