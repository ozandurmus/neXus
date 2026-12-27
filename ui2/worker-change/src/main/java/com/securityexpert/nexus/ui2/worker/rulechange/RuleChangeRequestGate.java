package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * The one admission of a rule change request ({@code RULE_CHANGE_JOBS_CONTRACT} sections 3 and 7). A vendor client asks
 * it before the sign-in, before every rule request and before every commit or publish, and sends only on an empty answer.
 * Every call reads the switches again, so a switch turned off during a run stops before the next request.
 *
 * <p>The gate registry is read here and not through {@code GateResolver}: the resolver refuses every signed-off class 3 row
 * of any other caller, and that stays so. A line needs exactly one signed-off row with its own id and class; V469 ships
 * one for each of the 16 lines the Product Owner approved on 2026-12-26.</p>
 */
public final class RuleChangeRequestGate {

    /** What a run acts on: the manager, one device group or domain, and the chosen credential. */
    public record Scope(RuleChangeVendor vendor, String managerDeviceId, String targetName,
            String credentialReferenceId) {
        public Scope {
            Objects.requireNonNull(vendor, "vendor");
            Objects.requireNonNull(managerDeviceId, "managerDeviceId");
            Objects.requireNonNull(targetName, "targetName");
            Objects.requireNonNull(credentialReferenceId, "credentialReferenceId");
        }

        @Override
        public String toString() {
            return "Scope[" + vendor + "]";
        }
    }

    /** The switches as stored now; {@code RuleChangeSettingsRepository} in production. */
    public interface Switches {
        boolean vendorEnabled(RuleChangeVendor vendor);

        boolean managerReadsPaused(String managerDeviceId);

        boolean targetAllowed(String managerDeviceId, String targetName);

        boolean accountAllowed(String credentialReferenceId, String managerDeviceId);
    }

    private final RuleChangeLock lock;
    private final Switches switches;
    private final GateRegistryPort gates;

    public RuleChangeRequestGate(RuleChangeLock lock, Switches switches, GateRegistryPort gates) {
        this.lock = Objects.requireNonNull(lock, "lock");
        this.switches = Objects.requireNonNull(switches, "switches");
        this.gates = Objects.requireNonNull(gates, "gates");
    }

    /** The four switches of contract section 3, and the stop of manager reads. */
    public Optional<RuleChangeRefusal> switchesRefusal(Scope scope) {
        if (!lock.enabled()) {
            return Optional.of(RuleChangeRefusal.RULE_CHANGE_LOCKED);
        }
        if (!switches.vendorEnabled(scope.vendor())) {
            return Optional.of(RuleChangeRefusal.VENDOR_SWITCH_OFF);
        }
        if (switches.managerReadsPaused(scope.managerDeviceId())) {
            return Optional.of(RuleChangeRefusal.MANAGER_READS_PAUSED);
        }
        if (!switches.targetAllowed(scope.managerDeviceId(), scope.targetName())) {
            return Optional.of(RuleChangeRefusal.TARGET_NOT_PERMITTED);
        }
        if (!switches.accountAllowed(scope.credentialReferenceId(), scope.managerDeviceId())) {
            return Optional.of(RuleChangeRefusal.CREDENTIAL_NOT_PERMITTED);
        }
        return Optional.empty();
    }

    /** Before the sign-in, every rule request and every commit or publish. Empty means: send it. */
    public Optional<RuleChangeRefusal> admit(Scope scope, RuleChangeRequestLine line) {
        return switchesRefusal(scope).or(() -> gateRefusal(scope, line));
    }

    /**
     * A read that follows a commit or publish that was already sent: it is followed to its end even when a switch was
     * turned off meanwhile. Only a read line is admitted here, and it still needs its gate row.
     */
    public Optional<RuleChangeRefusal> admitFollowUp(Scope scope, RuleChangeRequestLine line) {
        if (line.isWrite()) {
            throw new IllegalArgumentException("a follow-up is a read: " + line);
        }
        return gateRefusal(scope, line);
    }

    private Optional<RuleChangeRefusal> gateRefusal(Scope scope, RuleChangeRequestLine line) {
        if (line.vendor() != scope.vendor()) {
            throw new IllegalArgumentException("line " + line + " is not a line of " + scope.vendor());
        }
        List<GateRow> rows = gates.findByCanonicalKey(new CanonicalCommandKey(line.vendor().value(),
                line.platformRoleScope(), RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId()));
        boolean signedOff = rows.size() == 1
                && rows.get(0).signOffState() == SignOffState.SIGNED_OFF
                && rows.get(0).gateId().equals(line.gateId())
                && rows.get(0).actionClass() == line.actionClass();
        return signedOff ? Optional.empty() : Optional.of(RuleChangeRefusal.COMMAND_GATE_UNAVAILABLE);
    }
}
