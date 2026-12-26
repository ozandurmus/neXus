package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.Optional;

/** The two manager kinds a rule change job can target; {@link #value()} is the stored {@code vendor_hint}. */
public enum RuleChangeVendor {
    PALO_ALTO("palo_alto", RuleChangeJob.PAN),
    CHECK_POINT("check_point", RuleChangeJob.CP);

    private final String value;
    private final String jobType;

    RuleChangeVendor(String value, String jobType) {
        this.value = value;
        this.jobType = jobType;
    }

    public String value() {
        return value;
    }

    public String jobType() {
        return jobType;
    }

    public static Optional<RuleChangeVendor> of(String value) {
        for (RuleChangeVendor vendor : values()) {
            if (vendor.value.equals(value)) {
                return Optional.of(vendor);
            }
        }
        return Optional.empty();
    }
}
