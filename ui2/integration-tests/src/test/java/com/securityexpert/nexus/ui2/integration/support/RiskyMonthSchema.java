package com.securityexpert.nexus.ui2.integration.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * The monthly risky rules tables for tests while their migration has no number: the SQL of the design note, run in one transaction as
 * the migration role. When the migration file is added, this class, its resource and the calls of {@link #apply} are removed.
 */
public final class RiskyMonthSchema {
    public static final String RESOURCE = "/risky-month/policy_risky_month.sql";

    private RiskyMonthSchema() {}

    public static String sql() {
        try (var in = RiskyMonthSchema.class.getResourceAsStream(RESOURCE)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        }
    }

    public static void apply(Ui2PostgresFixture fixture) {
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try (Statement statement = db.createStatement()) {
                statement.execute(sql());
            }
            db.commit();
        } catch (SQLException failed) {
            throw new IllegalStateException(failed);
        }
    }
}
