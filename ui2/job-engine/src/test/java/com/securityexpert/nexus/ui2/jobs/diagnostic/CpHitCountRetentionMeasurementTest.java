package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.Settings;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/** The one-time Check Point retention measurement: exact literal, one domain by setting, MEASUREMENT_ONLY-only resolver. */
class CpHitCountRetentionMeasurementTest {
    private static final String DOMAIN = "FW-TANGO-CMA-01";
    private static final String UID_SHAPED = "00000000-0000-4000-8000-0000000000d1";

    private static List<GateRow> fixture() {
        return GateRegistryFixtureLoader.loadFromStream(CpHitCountRetentionMeasurementTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
    }

    private static GateRegistryPort registry(List<GateRow> rows) {
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static GateRow base() {
        return fixture().stream().filter(r -> r.gateId().equals(CpHitCountRetentionMeasurement.GATE_ID)).findFirst().orElseThrow();
    }

    private static GateRow copy(GateRow row, String gateId, String literal, ActionClass actionClass, SignOffState state, int timeout,
            String retry) {
        return new GateRow(gateId, row.vendor(), row.platformRoleScope(), row.shellContext(), row.transportKind(), literal,
                actionClass, state, timeout, retry, row.maxFrequency(), row.sessionReuseRule(), row.unsupportedBehaviorRef(),
                row.secretOutputRisk(), row.safeTelemetryFields(), row.sourceDocumentPointer());
    }

    @Test
    void theLiteralIsExactlyTheApprovedOneWithTheDomainSubstituted() {
        assertEquals(4, CpHitCountRetentionMeasurement.MAX_ATTEMPTS);
        assertEquals("mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties", CpHitCountRetentionMeasurement.TEMPLATE);
        assertEquals(Optional.of("mgmt_cli -r true -d '" + DOMAIN + "' -f json show-global-properties"),
                CpHitCountRetentionMeasurement.command(DOMAIN));
        for (String bad : new String[] {null, "", " ", "short", DOMAIN + " ", " " + DOMAIN, DOMAIN + "'", "a'b-12345678", DOMAIN + ";id",
                "x".repeat(65), "domain with space", DOMAIN + "\n", "$(id)-1234567"}) {
            assertTrue(CpHitCountRetentionMeasurement.command(bad).isEmpty(), String.valueOf(bad));
        }
    }

    @Test
    void aUuidShapedValueIsNeverADomainName() {
        GateRegistryPort gates = registry(fixture());
        for (String uid : new String[] {UID_SHAPED, UID_SHAPED.toUpperCase(), "  " + UID_SHAPED + " "}) {
            assertFalse(CpHitCountRetentionMeasurement.validDomainId(uid.strip()), uid);
            assertTrue(CpHitCountRetentionMeasurement.command(uid.strip()).isEmpty(), uid);
            Settings settings = new Settings(uid);
            assertTrue(settings.invalid(), uid);
            assertEquals(Optional.empty(), settings.allowedDomain(), uid);
            assertTrue(CpHitCountRetentionMeasurement.issuable(uid.strip(), settings, gates).isEmpty(), uid);
        }
        assertTrue(CpHitCountRetentionMeasurement.validDomainId(UID_SHAPED + "-x"), "only the exact uid shape is refused");
    }

    @Test
    void theFixtureRowIsAMeasurementOnlyClassZeroReadAndResolves() {
        GateRow row = base();
        assertEquals(CpHitCountRetentionMeasurement.TEMPLATE, row.canonicalCommandKey());
        assertEquals(SignOffState.MEASUREMENT_ONLY, row.signOffState());
        assertEquals(ActionClass.CLASS_0_READ, row.actionClass());
        assertEquals(30, row.timeoutS());
        assertEquals("none", row.retryRule());
        assertFalse(row.violatesWriteMarkerDenylist());
        var gate = CpHitCountRetentionMeasurement.gate(registry(fixture()));
        assertTrue(gate.isPresent());
        assertEquals(CpHitCountRetentionMeasurement.GATE_ID, gate.get().gateId());
    }

    @Test
    void withoutTheSettingNothingIsIssuable() {
        GateRegistryPort gates = registry(fixture());
        for (Settings off : new Settings[] {new Settings(null), new Settings(""), new Settings("  "), new Settings("not a domain id"), null}) {
            assertTrue(CpHitCountRetentionMeasurement.issuable(DOMAIN, off, gates).isEmpty());
        }
        assertTrue(new Settings("bad id").invalid());
        assertFalse(new Settings(null).invalid());
        assertEquals(Optional.empty(), Settings.from(name -> null).allowedDomain(), "unset in the environment: nothing runs");
        assertEquals(Optional.of(DOMAIN), Settings.from(Map.of(CpHitCountRetentionMeasurement.DOMAIN_SETTING, DOMAIN)::get).allowedDomain());
    }

    @Test
    void onlyTheOneDomainTheSettingNamesIsIssuable() {
        GateRegistryPort gates = registry(fixture());
        Settings on = new Settings(DOMAIN);
        assertTrue(CpHitCountRetentionMeasurement.issuable(DOMAIN, on, gates).isPresent());
        assertTrue(CpHitCountRetentionMeasurement.issuable("FW-TANGO-CMA-02", on, gates).isEmpty());
        assertTrue(CpHitCountRetentionMeasurement.issuable(DOMAIN.toLowerCase(), on, gates).isEmpty(), "identifiers are opaque: no case folding");
        assertTrue(CpHitCountRetentionMeasurement.issuable(null, on, gates).isEmpty());
    }

    @Test
    void onlyAMeasurementOnlyClassZeroRowWithTheExactShapeResolves() {
        GateRow base = base();
        for (SignOffState state : SignOffState.values()) {
            if (state == SignOffState.MEASUREMENT_ONLY) continue;
            assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                    ActionClass.CLASS_0_READ, state, 30, "none")))).isEmpty(), state.name());
        }
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_1_RECOVERY_WRITE, SignOffState.MEASUREMENT_ONLY, 30, "none")))).isEmpty(), "a write class");
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, 300, "none")))).isEmpty(), "another timeout");
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(copy(base, base.gateId(), base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, 30, "once")))).isEmpty(), "a retry");
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(copy(base, "cp_other", base.canonicalCommandKey(),
                ActionClass.CLASS_0_READ, SignOffState.MEASUREMENT_ONLY, 30, "none")))).isEmpty(), "another gate id");
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of(base, base))).isEmpty(), "ambiguous: two rows");
        assertTrue(CpHitCountRetentionMeasurement.gate(registry(List.of())).isEmpty(), "no row");
        assertTrue(CpHitCountRetentionMeasurement.gate(null).isEmpty());
        assertTrue(CpHitCountRetentionMeasurement.gate(key -> { throw new IllegalStateException("database down"); }).isEmpty());
    }
}
