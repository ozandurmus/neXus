package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Real-PostgreSQL proof of V393 (PO 2026-12-15, Mythos M-01): the {@code role:script_executor} row is listed and bindable like
 * the built-in roles, and {@code script.schedule_actor_fingerprint} follows the actor who sets the schedule, so a scheduled
 * run can be held to the script_run rule for that actor at dispatch.
 */
class ScriptScheduleActorPostgresTest {

    private static final Instant BASE = Instant.parse("2026-12-15T10:00:00Z");
    private static final String SHA = "e".repeat(64);
    private static final String ALICE = "aaaaaaaaaaaa";
    private static final String BOB = "bbbbbbbbbbbb";

    private static Ui2PostgresFixture fixture;
    private static JooqScriptRepository repo;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("script_schedule_actor");
        repo = new JooqScriptRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static String create(String suffix, Optional<String> schedule, String actor) {
        String id = "script-actor-" + suffix;
        ScriptRecord script = new ScriptRecord(id, "owner-test-" + suffix, "sh", 1, true, schedule, 300, List.of(), List.of(),
                List.of(), "none", "role:operator", actor, BASE, BASE);
        ScriptVersionRecord version = new ScriptVersionRecord(id, 1, SHA, 42L, "script_body/" + id + "/" + SHA + ".enc", "key-1",
                new byte[32], List.of(new ScriptSecretFinding(1, "CREDENTIAL_ASSIGNMENT")), List.of(), List.of(), actor, BASE);
        repo.create(script, version, actor, ActionRegistry.SCRIPT_WRITE);
        return id;
    }

    private static void settings(String id, Optional<String> schedule, String actor) {
        assertTrue(repo.updateSettings(id, true, schedule, 300, List.of(), List.of(), List.of(), "none", "role:operator", actor,
                ActionRegistry.SCRIPT_WRITE).isPresent());
    }

    @Test
    void theScriptExecutorRoleIsListedAsASystemRoleLikeTheBuiltInOnes() throws Exception {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rs = st.executeQuery("select name, is_system from rbac_roles where token_string = 'role:script_executor'")) {
            assertTrue(rs.next());
            assertEquals("Script Executor", rs.getString("name"));
            assertTrue(rs.getBoolean("is_system"));
            assertFalse(rs.next());
        }
    }

    @Test
    void aScriptCreatedWithAScheduleIsOwnedByItsCreatorAndOneWithoutHasNoOwner() {
        String scheduled = create("created", Optional.of("0 3 * * *"), ALICE);
        String unscheduled = create("unscheduled", Optional.empty(), ALICE);
        assertEquals(Optional.of(ALICE), repo.findScheduleActor(scheduled));
        assertEquals(Optional.empty(), repo.findScheduleActor(unscheduled));
        assertEquals(Optional.empty(), repo.findScheduleActor("script-actor-missing"));
    }

    @Test
    void settingOrChangingTheScheduleMovesTheOwnerAndAnUnchangedScheduleKeepsIt() {
        String id = create("moves", Optional.of("0 3 * * *"), ALICE);

        settings(id, Optional.of("0 3 * * *"), BOB);
        assertEquals(Optional.of(ALICE), repo.findScheduleActor(id), "another admin saving the same schedule does not take it over");

        settings(id, Optional.of("30 4 * * *"), BOB);
        assertEquals(Optional.of(BOB), repo.findScheduleActor(id), "changing the schedule makes the changer its owner");

        settings(id, Optional.empty(), ALICE);
        assertEquals(Optional.empty(), repo.findScheduleActor(id), "no schedule, no owner");

        settings(id, Optional.of("0 5 * * *"), ALICE);
        assertEquals(Optional.of(ALICE), repo.findScheduleActor(id));
    }

    @Test
    void aVersionSavedWithACredentialFindingStoresTheKindNeverAValue() {
        String id = create("finding", Optional.empty(), ALICE);
        var stored = repo.findVersion(id, 1).orElseThrow();
        assertEquals(List.of(new ScriptSecretFinding(1, "CREDENTIAL_ASSIGNMENT")), stored.secretFindings());
    }
}
