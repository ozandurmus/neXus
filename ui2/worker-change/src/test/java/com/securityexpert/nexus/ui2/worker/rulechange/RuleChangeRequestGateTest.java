package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

class RuleChangeRequestGateTest {

    private static final class Stored implements RuleChangeRequestGate.Switches {
        boolean vendor = true;
        boolean paused;
        boolean target = true;
        boolean account = true;

        @Override
        public boolean vendorEnabled(RuleChangeVendor v) {
            return vendor;
        }

        @Override
        public boolean managerReadsPaused(String managerDeviceId) {
            return paused;
        }

        @Override
        public boolean targetAllowed(String managerDeviceId, String targetName) {
            return target;
        }

        @Override
        public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
            return account;
        }
    }

    /** Gate rows made up inside this test; the shipped rows have their own test below. */
    private static final class Rows implements GateRegistryPort {
        final Map<String, List<GateRow>> byKey = new HashMap<>();

        void add(RuleChangeRequestLine line, SignOffState state, ActionClass actionClass) {
            byKey.computeIfAbsent(line.gateId(), k -> new ArrayList<>()).add(new GateRow(line.gateId(),
                    line.vendor().value(), line.platformRoleScope(), RuleChangeRequestLine.SHELL_CONTEXT,
                    line.transportKind(), line.gateId(), actionClass, state, 60, "none", "test", "test", "test",
                    "test", List.of(), "test"));
        }

        @Override
        public List<GateRow> findByCanonicalKey(CanonicalCommandKey key) {
            return byKey.getOrDefault(key.commandKey(), List.of());
        }
    }

    private final Stored stored = new Stored();
    private final Rows rows = new Rows();

    private RuleChangeRequestGate gate(boolean unlocked) {
        return new RuleChangeRequestGate(new RuleChangeLock(unlocked), stored, rows);
    }

    private static RuleChangeRequestGate.Scope scope(RuleChangeRequestLine line) {
        return new RuleChangeRequestGate.Scope(line.vendor(), "manager-1", "DG-TANGO", "cred-1");
    }

    private void signOffEveryLine() {
        for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
            rows.add(line, SignOffState.SIGNED_OFF, line.actionClass());
        }
    }

    private void assertEveryLine(RuleChangeRequestGate gate, Optional<RuleChangeRefusal> expected) {
        for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
            assertEquals(expected, gate.admit(scope(line), line), line.name());
        }
    }

    @Test
    void withoutAGateRowEveryLineIsRefusedEvenWithEverySwitchOn() {
        assertEveryLine(gate(true), Optional.of(RuleChangeRefusal.COMMAND_GATE_UNAVAILABLE));
    }

    @Test
    void withTheRowsOfThisTestEveryLineIsAdmitted() {
        signOffEveryLine();
        assertEveryLine(gate(true), Optional.empty());
    }

    @Test
    void theShippedRowsAdmitEveryLineAndARemovedRowRefusesThatLine() {
        List<GateRow> shipped = GateRegistryFixtureLoader.loadFromStream(
                getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        for (RuleChangeRequestLine removed : RuleChangeRequestLine.values()) {
            RuleChangeRequestGate gate = new RuleChangeRequestGate(new RuleChangeLock(true), stored,
                    key -> shipped.stream().filter(row -> row.key().equals(key)
                            && !row.gateId().equals(removed.gateId())).toList());
            for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
                assertEquals(line == removed ? Optional.of(RuleChangeRefusal.COMMAND_GATE_UNAVAILABLE) : Optional.empty(),
                        gate.admit(scope(line), line), line.name() + " without " + removed.name());
            }
        }
    }

    @Test
    void eachSwitchOffStops() {
        signOffEveryLine();
        assertEveryLine(gate(false), Optional.of(RuleChangeRefusal.RULE_CHANGE_LOCKED));
        stored.vendor = false;
        assertEveryLine(gate(true), Optional.of(RuleChangeRefusal.VENDOR_SWITCH_OFF));
        stored.vendor = true;
        stored.paused = true;
        assertEveryLine(gate(true), Optional.of(RuleChangeRefusal.MANAGER_READS_PAUSED));
        stored.paused = false;
        stored.target = false;
        assertEveryLine(gate(true), Optional.of(RuleChangeRefusal.TARGET_NOT_PERMITTED));
        stored.target = true;
        stored.account = false;
        assertEveryLine(gate(true), Optional.of(RuleChangeRefusal.CREDENTIAL_NOT_PERMITTED));
    }

    @Test
    void aSwitchTurnedOffDuringARunStopsTheNextRequestAndASentCommitIsStillFollowed() {
        signOffEveryLine();
        RuleChangeRequestGate gate = gate(true);
        var scope = scope(RuleChangeRequestLine.P5);
        assertEquals(Optional.empty(), gate.admit(scope, RuleChangeRequestLine.P5));
        stored.vendor = false;
        assertEquals(Optional.of(RuleChangeRefusal.VENDOR_SWITCH_OFF), gate.admit(scope, RuleChangeRequestLine.P9));
        assertEquals(Optional.empty(), gate.admitFollowUp(scope, RuleChangeRequestLine.P2));
        assertThrows(IllegalArgumentException.class, () -> gate.admitFollowUp(scope, RuleChangeRequestLine.P9));
    }

    @Test
    void aRowThatIsNotSignedOffOrHasAnotherClassOrIsDoubledRefuses() {
        rows.add(RuleChangeRequestLine.C3, SignOffState.MEASUREMENT_ONLY, ActionClass.CLASS_3_CONFIGURATION_WRITE);
        rows.add(RuleChangeRequestLine.C4, SignOffState.SIGNED_OFF, ActionClass.CLASS_0_READ);
        rows.add(RuleChangeRequestLine.C5, SignOffState.SIGNED_OFF, ActionClass.CLASS_3_CONFIGURATION_WRITE);
        rows.add(RuleChangeRequestLine.C5, SignOffState.SIGNED_OFF, ActionClass.CLASS_3_CONFIGURATION_WRITE);
        for (RuleChangeRequestLine line : List.of(RuleChangeRequestLine.C3, RuleChangeRequestLine.C4,
                RuleChangeRequestLine.C5)) {
            assertEquals(Optional.of(RuleChangeRefusal.COMMAND_GATE_UNAVAILABLE),
                    gate(true).admit(scope(line), line), line.name());
        }
    }
}
