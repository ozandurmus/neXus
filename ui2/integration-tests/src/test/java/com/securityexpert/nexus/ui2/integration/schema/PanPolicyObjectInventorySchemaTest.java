package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.FlywayMigrationRunner;
import java.nio.file.*;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.*;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * V288 (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.1, PANINV-1): three additive tables with exactly the listed columns, CHECKs
 * and keys; a database at the previous version migrates to it without altering any existing table, trigger or function.
 */
class PanPolicyObjectInventorySchemaTest {
    private static final List<String> NEW_TABLES = List.of("pan_policy_json_chunk", "pan_policy_object_inventory", "pan_policy_snapshot_scope");
    private static final String HASH = "a".repeat(64);

    private static List<String> rows(Connection db, String sql) throws SQLException {
        List<String> out = new ArrayList<>();
        try (var statement = db.createStatement(); var rows = statement.executeQuery(sql)) {
            while (rows.next()) out.add(rows.getString(1));
        }
        return out;
    }

    /** Everything that exists before V288, as text: columns, constraints, triggers and function bodies of every other object. */
    private static List<String> catalogue(Connection db) throws SQLException {
        List<String> out = new ArrayList<>();
        out.addAll(rows(db, "select 'column:' || table_name || '.' || column_name || ':' || data_type || ':' || is_nullable || ':' || coalesce(column_default, '') "
            + "from information_schema.columns where table_schema = 'public' and table_name not like 'pan\\_policy\\_%' order by 1"));
        out.addAll(rows(db, "select 'constraint:' || conrelid::regclass || ':' || conname || ':' || pg_get_constraintdef(oid) from pg_constraint "
            + "where connamespace = 'public'::regnamespace and conrelid::regclass::text not like 'pan\\_policy\\_%' order by 1"));
        out.addAll(rows(db, "select 'trigger:' || tgrelid::regclass || ':' || tgname || ':' || pg_get_triggerdef(oid) from pg_trigger "
            + "where not tgisinternal and tgrelid::regclass::text not like 'pan\\_policy\\_%' order by 1"));
        out.addAll(rows(db, "select 'function:' || p.proname || ':' || md5(pg_get_functiondef(p.oid)) from pg_proc p "
            + "where p.pronamespace = 'public'::regnamespace and p.prokind = 'f' order by 1"));
        return out;
    }

    @Test void migratingFromTheVersionBeforeAddsOnlyTheThreeTables() throws Exception {
        Path before = Files.createTempDirectory("ui2-migrations-before-v288");
        Path through = Files.createTempDirectory("ui2-migrations-through-v288");
        try (Stream<Path> files = Files.list(Ui2PostgresFixture.migrationDirectory())) {
            for (Path file : files.filter(f -> f.getFileName().toString().endsWith(".sql")).toList()) {
                String name = file.getFileName().toString();
                int version = Integer.parseInt(name.substring(1, name.indexOf("__")));
                if (version < 288) Files.copy(file, before.resolve(name));
                if (version <= 288) Files.copy(file, through.resolve(name));
            }
        }
        try (var fixture = Ui2PostgresFixture.create("pan_inventory_from_main")) {
            new FlywayMigrationRunner(fixture.databaseJdbcUrl(), fixture.migrateUserSecretFile(), fixture.migratePasswordSecretFile(),
                    "filesystem:" + before).migrate();
            List<String> existing;
            try (var db = fixture.migrateConnection()) {
                assertEquals(List.of(), rows(db, "select tablename from pg_tables where tablename like 'pan\\_policy\\_%'"));
                existing = catalogue(db);
            }
            // Later migrations (V289 and above) are applied after this check, so they cannot change what V288 alone did.
            var result = new FlywayMigrationRunner(fixture.databaseJdbcUrl(), fixture.migrateUserSecretFile(), fixture.migratePasswordSecretFile(),
                    "filesystem:" + through).migrate();
            assertEquals(1, result.migrationsExecuted, "only V288 is pending");
            try (var db = fixture.migrateConnection()) {
                assertEquals(NEW_TABLES, rows(db, "select tablename from pg_tables where tablename like 'pan\\_policy\\_%' order by 1"));
                assertEquals("288", rows(db, "select max(version::int)::text from flyway_schema_history where success").get(0));
                assertEquals(existing, catalogue(db), "no existing table, constraint, trigger or function changed");
                assertEquals(List.of("device-group name"), rows(db, "select reason from audit_redaction_policy "
                    + "where table_name = 'pan_policy_object_inventory' and column_name = 'scope_name' and tier = 2"));
            }
        } finally {
            for (Path dir : List.of(before, through)) {
                try (Stream<Path> files = Files.list(dir)) { for (Path file : files.toList()) Files.delete(file); }
                Files.delete(dir);
            }
        }
    }

    @Test void columnsChecksAndKeysAreExactlyTheContractsAndNothingElse() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pan_inventory_schema"); var db = fixture.appConnection()) {
            assertEquals(List.of(
                "attempt_reason:text:YES", "attempt_status:text:NO", "attempted_at:timestamp with time zone:NO", "chunk_count:integer:NO",
                "chunk_generation:text:NO", "collected_at:timestamp with time zone:NO", "content_hash:text:NO", "depth:smallint:NO",
                "object_count:integer:NO", "parent_scope_ref:text:YES", "scope_kind:text:NO", "scope_name:text:NO", "scope_ref:text:NO",
                "source_id:text:NO"), rows(db, columns("pan_policy_object_inventory")));
            assertEquals(List.of("generation:text:NO", "ordinal:integer:NO", "payload:bytea:NO", "plain_bytes:integer:NO",
                "scope_ref:text:NO", "source_id:text:NO", "unreferenced_since:timestamp with time zone:YES"),
                rows(db, columns("pan_policy_json_chunk")));
            assertEquals(List.of("chunk_generation:text:NO", "content_hash:text:NO", "depth:smallint:NO", "policy_id:text:NO", "scope_ref:text:NO"),
                rows(db, columns("pan_policy_snapshot_scope")));
            // Keys.
            assertEquals(List.of("PRIMARY KEY (source_id, scope_ref)"), rows(db, constraints("pan_policy_object_inventory", "p")));
            assertEquals(List.of("PRIMARY KEY (generation, ordinal)"), rows(db, constraints("pan_policy_json_chunk", "p")));
            assertEquals(List.of("PRIMARY KEY (policy_id, depth)"), rows(db, constraints("pan_policy_snapshot_scope", "p")));
            assertEquals(List.of("UNIQUE (policy_id, scope_ref)"), rows(db, constraints("pan_policy_snapshot_scope", "u")));
            assertEquals(List.of("FOREIGN KEY (policy_id) REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE"),
                rows(db, constraints("pan_policy_snapshot_scope", "f")));
            assertEquals(List.of(), rows(db, constraints("pan_policy_object_inventory", "f")));
            assertEquals(List.of(), rows(db, constraints("pan_policy_json_chunk", "f")));
            // CHECKs: every one of the contract and no other (a NOT NULL is not a CHECK constraint in pg_constraint).
            assertEquals(sorted(List.of(
                "CHECK (((attempt_status = 'RESOLVED'::text) = (attempt_reason IS NULL)))",
                "CHECK ((attempt_status = ANY (ARRAY['RESOLVED'::text, 'COLLECTION_FAILED'::text])))",
                "CHECK ((chunk_count >= 0))",
                "CHECK ((content_hash ~ '^[0-9a-f]{64}$'::text))",
                "CHECK (((depth >= 0) AND (depth <= 32)))",
                "CHECK ((object_count >= 0))",
                "CHECK (((scope_kind = 'SHARED'::text) = (parent_scope_ref IS NULL)))",
                "CHECK ((scope_kind = ANY (ARRAY['SHARED'::text, 'DEVICE_GROUP'::text])))")), sorted(rows(db, constraints("pan_policy_object_inventory", "c"))));
            assertEquals(sorted(List.of("CHECK ((ordinal >= 0))", "CHECK (((plain_bytes >= 0) AND (plain_bytes <= 1048576)))",
                "CHECK ((octet_length(payload) <= 1048576))")), sorted(rows(db, constraints("pan_policy_json_chunk", "c"))));
            assertEquals(sorted(List.of("CHECK ((content_hash ~ '^[0-9a-f]{64}$'::text))", "CHECK (((depth >= 0) AND (depth <= 32)))")),
                sorted(rows(db, constraints("pan_policy_snapshot_scope", "c"))));
        }
    }

    @Test void everyContractCheckRefusesItsViolation() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pan_inventory_checks"); var db = fixture.appConnection()) {
            String insert = "insert into pan_policy_object_inventory(source_id, scope_ref, scope_kind, parent_scope_ref, depth, scope_name, collected_at, "
                + "attempted_at, attempt_status, attempt_reason, content_hash, object_count, chunk_generation, chunk_count) values ";
            String ok = "('s','shared','SHARED',null,0,'Shared',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)";
            try (var statement = db.createStatement()) { assertEquals(1, statement.executeUpdate(insert + ok)); }
            for (String bad : List.of(
                "('s','r1','OTHER',null,0,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)",
                "('s','r2','SHARED','up',0,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)",
                "('s','r3','DEVICE_GROUP',null,1,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)",
                "('s','r4','DEVICE_GROUP','shared',33,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)",
                "('s','r5','DEVICE_GROUP','shared',-1,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',1)",
                "('s','r6','DEVICE_GROUP','shared',1,'x',now(),now(),'DONE',null,'" + HASH + "',0,'g',1)",
                "('s','r7','DEVICE_GROUP','shared',1,'x',now(),now(),'RESOLVED','CODE','" + HASH + "',0,'g',1)",
                "('s','r8','DEVICE_GROUP','shared',1,'x',now(),now(),'COLLECTION_FAILED',null,'" + HASH + "',0,'g',1)",
                "('s','r9','DEVICE_GROUP','shared',1,'x',now(),now(),'RESOLVED',null,'" + "A".repeat(64) + "',0,'g',1)",
                "('s','r10','DEVICE_GROUP','shared',1,'x',now(),now(),'RESOLVED',null,'abc',0,'g',1)",
                "('s','r11','DEVICE_GROUP','shared',1,'x',now(),now(),'RESOLVED',null,'" + HASH + "',-1,'g',1)",
                "('s','r12','DEVICE_GROUP','shared',1,'x',now(),now(),'RESOLVED',null,'" + HASH + "',0,'g',-1)"))
                assertEquals("23514", sqlState(db, insert + bad), bad);
            assertEquals("23505", sqlState(db, insert + ok), "the key is (source, scope)");
            assertEquals("1", rows(db, "select count(*) from pan_policy_object_inventory").get(0));
            // A failed attempt carries a reason; both values are accepted together.
            try (var statement = db.createStatement()) {
                assertEquals(1, statement.executeUpdate(insert + "('s','r13','DEVICE_GROUP','shared',1,'DG-ALPHA',now(),now(),'COLLECTION_FAILED','SIZE_LIMIT','"
                    + HASH + "',0,'g',1)"));
            }
            // Chunk bounds.
            String chunk = "insert into pan_policy_json_chunk(generation, source_id, scope_ref, ordinal, payload, plain_bytes) values ";
            assertEquals("23514", sqlState(db, chunk + "('g','s','r',-1,decode('00','hex'),1)"));
            assertEquals("23514", sqlState(db, chunk + "('g','s','r',0,decode('00','hex'),-1)"));
            assertEquals("23514", sqlState(db, chunk + "('g','s','r',0,decode('00','hex'),1048577)"));
            assertEquals("23514", sqlState(db, chunk + "('g','s','r',0,decode(repeat('00', 1048577),'hex'),1)"));
            assertNull(sqlState(db, chunk + "('g','s','r',0,decode('00','hex'),1)"));
            assertEquals("23505", sqlState(db, chunk + "('g','s','r',0,decode('00','hex'),1)"));
            // Snapshot links: the snapshot must exist, hash and depth are bounded, a scope appears once per snapshot.
            String link = "insert into pan_policy_snapshot_scope(policy_id, depth, scope_ref, chunk_generation, content_hash) values ";
            assertEquals("23503", sqlState(db, link + "('missing',0,'a','g','" + HASH + "')"));
            try (var statement = db.createStatement()) {
                statement.executeUpdate("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ('p1', now(), '{}'::jsonb, '{}'::jsonb)");
            }
            assertEquals("23514", sqlState(db, link + "('p1',33,'a','g','" + HASH + "')"));
            assertEquals("23514", sqlState(db, link + "('p1',0,'a','g','nothex')"));
            assertNull(sqlState(db, link + "('p1',0,'a','g','" + HASH + "')"));
            assertEquals("23505", sqlState(db, link + "('p1',0,'b','g','" + HASH + "')"), "one generation per depth");
            assertEquals("23505", sqlState(db, link + "('p1',1,'a','g','" + HASH + "')"), "one depth per scope");
            try (var statement = db.createStatement()) {
                statement.executeUpdate("delete from policy_snapshot where policy_id = 'p1'");
            }
            assertEquals("0", rows(db, "select count(*) from pan_policy_snapshot_scope").get(0), "links go with their snapshot");
        }
    }

    private static List<String> sorted(List<String> values) { return values.stream().sorted().toList(); }
    private static String columns(String table) {
        return "select column_name || ':' || data_type || ':' || is_nullable from information_schema.columns "
            + "where table_schema = 'public' and table_name = '" + table + "' order by column_name";
    }
    private static String constraints(String table, String type) {
        return "select pg_get_constraintdef(oid) from pg_constraint where conrelid = 'public." + table + "'::regclass and contype = '" + type + "' "
            + "order by pg_get_constraintdef(oid)";
    }
    /** The SQLSTATE of a failing statement, or null when it succeeds. */
    private static String sqlState(Connection db, String sql) {
        try (var statement = db.createStatement()) { statement.executeUpdate(sql); return null; }
        catch (SQLException refused) { return refused.getSQLState(); }
    }
}
