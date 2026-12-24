package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Target;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;
import com.securityexpert.nexus.ui2.persistence.ipam.JooqDcNetworkRepository;

/**
 * The data center network table (V436) on PostgreSQL: a replace removes the earlier rows, the mapping is added, changed and
 * removed by exact VRF, and no network or name reaches the audit log. Synthetic values only.
 */
class DcNetworkRepositoryTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Instant AT = Instant.parse("2026-12-24T10:00:00Z");

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void aReplaceAndTheMappingAreStoredAndAuditedWithoutValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_dc")) {
            fixture.runFlyway();
            var repository = new JooqDcNetworkRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var full = new Row("100", "synthetic-app", "192.0.2.0/24", "VRF-ALPHA", "group-a", "tenant-a", "198.51.100.0/24");
            var bare = new Row(null, null, "203.0.113.0/24", null, null, null, null);

            repository.replace(ACTOR, AT, List.of(bare, full));
            assertEquals(List.of(full, bare), repository.rows().stream().map(s -> s.row()).toList(), "ordered by network");
            assertEquals(AT, repository.rows().get(0).importedAt());
            repository.replace(ACTOR, AT.plusSeconds(60), List.of(bare));
            assertEquals(List.of(bare), repository.rows().stream().map(s -> s.row()).toList());

            repository.saveMappings(ACTOR, List.of(new VrfMapping("VRF-ALPHA", Target.POLICY, "policy-1"),
                    new VrfMapping("vrf-alpha", Target.SWITCH, null)), List.of());
            repository.saveMappings(ACTOR, List.of(new VrfMapping("VRF-ALPHA", Target.SWITCH, null)), List.of("vrf-alpha"));
            assertEquals(List.of(new VrfMapping("VRF-ALPHA", Target.SWITCH, null)), repository.mappings());

            try (var db = fixture.migrateConnection()) {
                assertEquals(3, count(db, "select count(*) from audit_log where table_name = 'ipam_dc_network'"),
                        "insert, then delete and insert: one row per statement");
                assertEquals(4, count(db, "select count(*) from audit_log where table_name = 'ipam_vrf_mapping'"));
                assertEquals(0, count(db, "select count(*) from audit_log where table_name like 'ipam_%' and "
                        + "(coalesce(before_state::text, '') || coalesce(after_state::text, '')) ~ "
                        + "'192\\.0\\.2\\.|203\\.0\\.113\\.|synthetic-app|tenant-a|VRF-|vrf-|policy-1'"));
            }
        }
    }
}
