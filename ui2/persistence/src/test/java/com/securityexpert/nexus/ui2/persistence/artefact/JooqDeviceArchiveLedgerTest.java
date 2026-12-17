package com.securityexpert.nexus.ui2.persistence.artefact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.Record1;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockDataProvider;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;

class JooqDeviceArchiveLedgerTest {

    @Test
    void lastDeletedForQueriesDeletedRowsOrderedNewestFirstAndReturnsArchiveName() {
        List<String> executedSql = new ArrayList<>();
        DSLContext helper = DSL.using(SQLDialect.POSTGRES);
        Field<String> archiveName = DSL.field("archive_name", String.class);
        Result<Record1<String>> oneRow = helper.newResult(archiveName);
        oneRow.add(helper.newRecord(archiveName).values("backup_fw-tango-04_20261216.tgz"));

        MockDataProvider provider = ctx -> {
            executedSql.add(ctx.sql());
            return new MockResult[] { new MockResult(1, oneRow) };
        };
        var ledger = new JooqDeviceArchiveLedger(new JooqTransactionBoundary(
                DSL.using(new MockConnection(provider), SQLDialect.POSTGRES)));

        Optional<String> lastDeleted = ledger.lastDeletedFor("device-fw-tango-04");

        assertEquals(Optional.of("backup_fw-tango-04_20261216.tgz"), lastDeleted);
        assertEquals(1, executedSql.size());
        String sql = executedSql.get(0).toLowerCase(java.util.Locale.ROOT);
        assertTrue(sql.contains("from cp_device_archive"), sql);
        assertTrue(sql.contains("deleted_at is not null"), sql);
        assertTrue(sql.contains("order by deleted_at desc"), sql);
        assertTrue(sql.contains("limit 1"), sql);
    }

    @Test
    void lastDeletedForReturnsEmptyWhenNoDeletedRowExists() {
        DSLContext helper = DSL.using(SQLDialect.POSTGRES);
        Field<String> archiveName = DSL.field("archive_name", String.class);
        Result<Record1<String>> empty = helper.newResult(archiveName);

        MockDataProvider provider = ctx -> new MockResult[] { new MockResult(0, empty) };
        var ledger = new JooqDeviceArchiveLedger(new JooqTransactionBoundary(
                DSL.using(new MockConnection(provider), SQLDialect.POSTGRES)));

        assertEquals(Optional.empty(), ledger.lastDeletedFor("device-fw-tango-04"));
    }
}
