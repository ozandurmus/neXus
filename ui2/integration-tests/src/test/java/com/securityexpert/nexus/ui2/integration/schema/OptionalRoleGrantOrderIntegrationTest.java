package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;

/**
 * A program's database role holds the same rights whether it existed while the migrations ran or was created afterwards
 * and given them by its grant function (tools/delivery/*_db_login.py, DBA statement). Roles are cluster wide, so a right
 * a migration grants only {@code IF EXISTS} and the function does not list depends on the order of events.
 *
 * <p>One database: the real role exists before every migration ran on it; a role with a fresh name gets only what the
 * function grants. The two sets of direct ACL entries (database, schema, relation, column, sequence, function) are equal.</p>
 */
class OptionalRoleGrantOrderIntegrationTest {

    private static final String RIGHTS_SQL = """
            SELECT 'database:' || a.privilege_type FROM pg_database d, aclexplode(d.datacl) a
             WHERE d.datname = current_database() AND a.grantee = ?::regrole
            UNION ALL
            SELECT 'schema:' || n.nspname || ':' || a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a
             WHERE a.grantee = ?::regrole
            UNION ALL
            SELECT 'relation:' || c.oid::regclass::text || ':' || a.privilege_type FROM pg_class c, aclexplode(c.relacl) a
             WHERE a.grantee = ?::regrole
            UNION ALL
            SELECT 'column:' || c.oid::regclass::text || '.' || t.attname || ':' || a.privilege_type
              FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid, aclexplode(t.attacl) a
             WHERE a.grantee = ?::regrole
            UNION ALL
            SELECT 'function:' || p.oid::regprocedure::text || ':' || a.privilege_type FROM pg_proc p, aclexplode(p.proacl) a
             WHERE a.grantee = ?::regrole
            """;

    @Test
    void theScriptRunnerRoleHoldsTheSameRightsWheneverItWasCreated() throws Exception {
        assertSameRights("order_script_runner", List.of("script_runner"), "ui2_",
                "ui2_apply_script_runner_role_grants", false);
    }

    @Test
    void theChangeRoleHoldsTheSameRightsWheneverItWasCreated() throws Exception {
        assertSameRights("order_change", List.of("change"), "ui2_", "ui2_apply_change_role_grants", false);
    }

    @Test
    void theModuleRolesHoldTheSameRightsWheneverTheyWereCreated() throws Exception {
        assertSameRights("order_module",
                Ui2PostgresFixture.MODULE_ROLES.stream().map(r -> r.substring("ui2_".length())).toList(), "ui2_",
                "ui2_apply_module_role_grants", true);
    }

    /** {@code byPrefix}: the function takes a role name prefix (module roles), otherwise one role name. */
    private static void assertSameRights(String label, List<String> suffixes, String realPrefix, String function,
            boolean byPrefix) throws SQLException {
        byte[] random = new byte[6];
        new SecureRandom().nextBytes(random);
        String freshPrefix = "t" + HexFormat.of().formatHex(random) + "_";
        try (var fixture = Ui2PostgresFixture.create(label)) {
            // Before the first migration; a connection asked for now also makes runFlyway migrate for real (no copy).
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                for (String suffix : suffixes) {
                    createRole(st, realPrefix + suffix);
                }
            }
            fixture.runFlyway();
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                for (String suffix : suffixes) {
                    createRole(st, freshPrefix + suffix);
                }
            }
            try {
                try (Connection migrate = fixture.migrateConnection(); Statement st = migrate.createStatement()) {
                    st.execute("SELECT " + function + "('" + (byPrefix ? freshPrefix : freshPrefix + suffixes.get(0))
                            + "')");
                }
                // right -> the roles that differ on it
                Map<String, List<String>> onlyBefore = new LinkedHashMap<>();
                Map<String, List<String>> onlyAfter = new LinkedHashMap<>();
                try (Connection admin = fixture.adminDatabaseConnection()) {
                    for (String suffix : suffixes) {
                        Set<String> before = rights(admin, realPrefix + suffix);
                        Set<String> after = rights(admin, freshPrefix + suffix);
                        for (String right : before) {
                            if (!after.contains(right)) {
                                onlyBefore.computeIfAbsent(right, r -> new ArrayList<>()).add(suffix);
                            }
                        }
                        for (String right : after) {
                            if (!before.contains(right)) {
                                onlyAfter.computeIfAbsent(right, r -> new ArrayList<>()).add(suffix);
                            }
                        }
                    }
                }
                assertEquals("", describe("only-existing-before", onlyBefore) + describe("only-created-after", onlyAfter),
                        "rights depend on when the role was created (" + function + ")");
            } finally {
                try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                    for (String suffix : suffixes) {
                        st.execute("DROP OWNED BY " + freshPrefix + suffix);
                        st.execute("DROP ROLE " + freshPrefix + suffix);
                    }
                }
            }
        }
    }

    private static void createRole(Statement st, String role) throws SQLException {
        st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + role + "') THEN "
                + "CREATE ROLE " + role + " NOLOGIN; END IF; END $$");
    }

    private static Set<String> rights(Connection admin, String role) throws SQLException {
        Set<String> rights = new TreeSet<>();
        try (PreparedStatement select = admin.prepareStatement(RIGHTS_SQL)) {
            for (int i = 1; i <= 5; i++) {
                select.setString(i, role);
            }
            try (ResultSet rows = select.executeQuery()) {
                while (rows.next()) {
                    rights.add(rows.getString(1));
                }
            }
        }
        return rights;
    }

    private static String describe(String side, Map<String, List<String>> difference) {
        StringBuilder text = new StringBuilder();
        difference.forEach((right, roles) -> text.append(side).append(' ').append(right).append(' ').append(roles)
                .append("; "));
        return text.toString();
    }
}
