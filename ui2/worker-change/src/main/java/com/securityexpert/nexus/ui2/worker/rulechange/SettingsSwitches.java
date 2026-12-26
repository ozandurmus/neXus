package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/** The stored switches behind {@link RuleChangeRequestGate}; every question is a fresh read. */
final class SettingsSwitches implements RuleChangeRequestGate.Switches {

    private final RuleChangeSettingsRepository settings;

    SettingsSwitches(RuleChangeSettingsRepository settings) {
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    @Override
    public boolean vendorEnabled(RuleChangeVendor vendor) {
        return settings.vendorEnabled(vendor);
    }

    @Override
    public boolean managerReadsPaused(String managerDeviceId) {
        return settings.managerReadsPaused(managerDeviceId);
    }

    @Override
    public boolean targetAllowed(String managerDeviceId, String targetName) {
        return settings.targetAllowed(managerDeviceId, targetName);
    }

    @Override
    public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
        return settings.accountAllowed(credentialReferenceId, managerDeviceId);
    }
}
