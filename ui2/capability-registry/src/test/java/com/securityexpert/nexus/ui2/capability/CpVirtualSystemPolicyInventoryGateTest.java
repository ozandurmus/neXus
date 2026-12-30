package com.securityexpert.nexus.ui2.capability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

/** V503 (PO 2026-12-30, GI-1): the fixture row and the migration carry the P1 contract's literal exactly. */
class CpVirtualSystemPolicyInventoryGateTest {

    static final String APPROVED =
            ". /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv <VSID> >/dev/null && cpstat -f policy fw";

    @Test
    void theFixtureRowIsSignedOffReadWithTheApprovedBounds() {
        GateRow row = GateRegistryFixtureLoader.loadFromStream(getClass().getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream()
                .filter(r -> r.gateId().equals("cp_policy_install_cpstat_vsid_inventory")).findFirst().orElseThrow();
        assertEquals(APPROVED, row.canonicalCommandKey());
        assertEquals(SignOffState.SIGNED_OFF, row.signOffState());
        assertEquals("cp_gaia_gateway", row.platformRoleScope());
        assertEquals("expert", row.shellContext());
        assertFalse(row.canonicalCommandKey().contains("bash"));
    }

    @Test
    void v500SeedsTheSameLiteral() throws Exception {
        String sql = Files.readString(
                Path.of("../service/src/main/resources/db/migration/V503__cp_virtual_system_policy_install_time.sql"));
        assertTrue(sql.contains("'" + APPROVED + "'"));
        assertTrue(sql.contains("'read', 'SIGNED_OFF', 30, 'none'"));
        assertFalse(sql.contains("bash -" + "lc"));
    }
}
