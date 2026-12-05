package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/**
 * CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md (FROZEN, PO 2026-12-05): no Check Point gate row starts a login shell,
 * every environment-loading row carries the one shared prefix, and V306 is the migration that rewrites the rows already seeded.
 */
class CpRemoteShellNormalizationGateTest {

    private static final String LOGIN_SHELL = "bash -" + "lc";
    private static final String PHASE_1_PREFIX = LegacyCpShellText.PHASE_1_PREFIX;

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(CpRemoteShellNormalizationGateTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    @Test
    void noCheckPointRowStartsALoginShellOrKeepsThePhase1Prefix() {
        for (GateRow row : fixture()) {
            if (!"check_point".equals(row.vendor())) continue;
            String key = row.canonicalCommandKey();
            assertFalse(key.contains(LOGIN_SHELL) || key.contains("bash -l ") || key.contains("--login"), row.gateId() + ": " + key);
            assertFalse(key.startsWith(PHASE_1_PREFIX), row.gateId() + " still carries the phase 1 prefix");
        }
    }

    @Test
    void everyEnvironmentLoadingRowCarriesTheSharedPrefixAndNoRowSharesAKey() {
        List<GateRow> rows = fixture();
        long prefixed = rows.stream().filter(r -> r.canonicalCommandKey().startsWith("unset BASH_ENV ENV; . /etc/profile.d/CP.sh")
                && r.vendor().equals("check_point")).count();
        long shared = rows.stream().filter(r -> r.canonicalCommandKey().startsWith(CheckPointCommand.PREFIX)).count();
        assertTrue(prefixed > 100, "the login-shell and phase 1 rows are all prefixed now");
        assertEquals(prefixed, shared, "every row that loads the Check Point profile uses CheckPointCommand.PREFIX");
        assertEquals(rows.size(), rows.stream().map(GateRow::key).distinct().count(), "one row per canonical key");
    }

    @Test
    void theSharedConstantsAreTheFixtureRows() {
        Map<String, GateRow> byId = fixture().stream().collect(Collectors.toMap(GateRow::gateId, r -> r));
        assertEquals(GateRow.CP_CHASSIS_DOWN_COMMAND, byId.get(GateRow.CP_CHASSIS_DOWN_GATE).canonicalCommandKey());
        assertEquals(GateRow.CP_CHASSIS_UP_COMMAND, byId.get(GateRow.CP_CHASSIS_UP_GATE).canonicalCommandKey());
        assertEquals(CheckPointCommand.withVsenv("<VSID>", "clusterXL_admin down"), byId.get("cp_failover_down_vsid").canonicalCommandKey());
        assertEquals(CheckPointCommand.withVsenv("<VSID>", "clusterXL_admin up"), byId.get("cp_failover_up_vsid").canonicalCommandKey());
        assertEquals("expert_measure", byId.get("cp_syslog_measure_ls_hcp").shellContext());
        assertEquals("expert", byId.get("cp_sb_ls_hcp_last").shellContext());
    }

    @Test
    void v306RewritesEveryLoginShellRowAndThePhase1PrefixAndNothingElse() throws Exception {
        String sql = Files.readString(Path.of("../service/src/main/resources/db/migration/V306__cp_remote_shell_no_login_shell_all_rows.sql"));
        assertTrue(sql.contains("'" + CheckPointCommand.PREFIX + "'"), "the migration carries the shared prefix exactly");
        assertEquals(PHASE_1_PREFIX.length(), 80);
        assertTrue(sql.contains("'" + PHASE_1_PREFIX + "'"), "the migration matches the phase 1 prefix exactly");
        assertTrue(sql.contains("left(canonical_command_key, " + PHASE_1_PREFIX.length() + ")"));
        assertTrue(sql.contains("substr(canonical_command_key, " + (PHASE_1_PREFIX.length() + 1) + ")"));
        assertTrue(sql.contains("set_config('app.actor_fingerprint'") && sql.contains("gate_registry_update_by_migration"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("INSERT"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("DELETE"));
        assertEquals(3, sql.split("UPDATE gate_registry", -1).length - 1, "login shell rows, phase 1 prefix rows, one context");
        assertTrue(sql.contains("WHERE gate_id = 'cp_syslog_measure_ls_hcp' AND shell_context = 'expert'"));
        assertTrue(sql.contains("RAISE EXCEPTION"), "the migration verifies its own result");
    }
}
