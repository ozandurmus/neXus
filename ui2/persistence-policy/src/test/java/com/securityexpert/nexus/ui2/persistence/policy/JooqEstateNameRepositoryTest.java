package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The USER names of the flat read are the principals Overwatch stores (aiview free-text masking, PO 2026-11-30): the
 * local login name and the failover requesters, approvers and releasers. The read is one transaction, so one failing
 * query fails {@code flatNames()} whole -- the caller never gets a partial dictionary.
 */
class JooqEstateNameRepositoryTest {

    private static final class Capture implements TransactionBoundary {
        final List<String> statements = new ArrayList<>();
        final DSLContext dsl;

        Capture(String failOnTable) {
            Field<String> v = DSL.field(DSL.name("v"), String.class);
            dsl = DSL.using(new MockConnection(context -> {
                String sql = context.sql().toLowerCase(Locale.ROOT);
                statements.add(sql);
                if (failOnTable != null && sql.contains(" from " + failOnTable + " ")) throw new SQLException("synthetic read failure");
                if (sql.contains("grouping sets")) return new MockResult[] {new MockResult(0, DSL.using(SQLDialect.POSTGRES).newResult(
                        DSL.field(DSL.name("context"), String.class), DSL.field(DSL.name("routing_context"), String.class),
                        DSL.field(DSL.name("zone"), String.class)))};
                var result = DSL.using(SQLDialect.POSTGRES).newResult(v);
                result.add(DSL.using(SQLDialect.POSTGRES).newRecord(v).values("synthetic-name"));
                return new MockResult[] {new MockResult(1, result)};
            }), SQLDialect.POSTGRES);
        }

        @Override
        public <T> T inTransaction(Function<DSLContext, T> work) {
            return work.apply(dsl);
        }
    }

    /** The policy history columns are read through their indexes (V476), the other principal columns directly. */
    private static boolean reads(Capture capture, String table, String column) {
        String expected = table.equals("policy_rule_history")
                ? (column.equals("changed_by") ? JooqEstateNameRepository.CHANGED_BY_SQL
                        : JooqEstateNameRepository.BEFORE_CHANGED_BY_SQL)
                : "select distinct " + column + " as v from " + table + " where " + column + " is not null";
        return capture.statements.stream().anyMatch(s -> s.equals(expected.toLowerCase(Locale.ROOT)));
    }

    @Test
    void everyStoredPrincipalColumnIsReadAsAUserName() {
        Capture capture = new Capture(null);
        var names = new JooqEstateNameRepository(capture).flatNames();
        for (String[] column : List.of(
                new String[] {"policy_rule_history", "changed_by"}, new String[] {"policy_rule_history", "before_changed_by"},
                new String[] {"local_credentials", "local_identity_name"},
                new String[] {"failover_approval", "initiated_by"}, new String[] {"failover_approval", "approved_by"},
                new String[] {"failover_approval", "revoked_by"}, new String[] {"failover_run", "requested_by"},
                new String[] {"failover_resume", "initiated_by"}, new String[] {"failover_resume", "approved_by"},
                new String[] {"failover_sequence", "initiated_by"}, new String[] {"pan_config_sync", "initiated_by"},
                new String[] {"failover_quarantine", "acknowledged_by"}, new String[] {"failover_quarantine", "second_approver_id"},
                new String[] {"failover_schedules", "requester_id"}, new String[] {"failover_schedules", "approver_id"},
                new String[] {"failover_schedules", "cancelled_by"})) {
            assertTrue(reads(capture, column[0], column[1]), column[0] + "." + column[1] + " is a principal column");
        }
        assertEquals(16, names.stream().filter(n -> n.category() == JooqEstateNameRepository.Category.USER).count());
        assertEquals(16, JooqEstateNameRepository.userColumns().size());
    }

    /** {@code userColumns()} (read by the schema test) is exactly what {@code flatNames()} queries as USER. */
    @Test
    void userColumnsAreExactlyTheStatementsIssuedForUserNames() {
        Capture capture = new Capture(null);
        new JooqEstateNameRepository(capture).flatNames();
        java.util.Set<String> issued = new java.util.TreeSet<>();
        for (String column : JooqEstateNameRepository.userColumns()) {
            String[] parts = column.split("\\.");
            assertTrue(reads(capture, parts[0], parts[1]), column);
            issued.add(column);
        }
        assertEquals(issued, JooqEstateNameRepository.userColumns());
    }

    @Test
    void userNamesReadOnlyThePrincipalColumnsAndGiveTheUserValuesOfTheFlatRead() {
        Capture flat = new Capture(null);
        var users = new JooqEstateNameRepository(flat).flatNames().stream()
                .filter(n -> n.category() == JooqEstateNameRepository.Category.USER)
                .map(JooqEstateNameRepository.FlatName::value).toList();
        Capture only = new Capture(null);
        assertEquals(users, new JooqEstateNameRepository(only).userNames());
        assertEquals(JooqEstateNameRepository.userColumns().size(), only.statements.size());
        assertFalse(only.statements.stream().anyMatch(s -> s.contains("device_interface")));
    }

    @Test
    void opaqueIdsAndFingerprintsAreNeverReadAsNames() {
        Capture capture = new Capture(null);
        new JooqEstateNameRepository(capture).flatNames();
        for (String excluded : List.of("actor_fingerprint", "business_hours_ack_by", "approval_ack_by", "execution_nonce",
                "approval_id", "grant_id", "envelope_signature", "job_id", "uploaded_by", "created_by", "updated_by",
                "published_by", "confirmed_by", "uploader", "remote_user", "owner",
                "owner_instance", "effective_owner", "recorded_by", "authorized_by", "superseded_by", "built_by",
                "submitted_by", "review_by", "imported_by", "downloaded_by", "deleted_by",
                "cleanup_requested_by", "aligned_by", "frozen_by", "resolved_by", "diagnostic_viewed_by")) {
            assertFalse(capture.statements.stream().anyMatch(s -> s.contains("select distinct " + excluded + " ")), excluded);
        }
    }

    @Test
    void oneFailingPrincipalQueryFailsTheWholeReadNotAPartialList() {
        for (String table : List.of("local_credentials", "failover_approval", "failover_run", "failover_resume",
                "failover_sequence", "pan_config_sync", "failover_quarantine", "failover_schedules")) {
            Capture capture = new Capture(table);
            assertThrows(RuntimeException.class, () -> new JooqEstateNameRepository(capture).flatNames(), table);
        }
    }
}
