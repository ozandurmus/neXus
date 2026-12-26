package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Objects;
import java.util.function.BooleanSupplier;

import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;

/** The client of a job's manager and the account of its credential; built by the program's wiring. */
@FunctionalInterface
public interface PanConnector {

    /** @param password read once for the sign-in and overwritten after it */
    record Connection(PanRuleChangeClient client, String account, char[] password) {
        public Connection {
            Objects.requireNonNull(client, "client");
            Objects.requireNonNull(account, "account");
            Objects.requireNonNull(password, "password");
        }

        @Override
        public String toString() {
            return "Connection[redacted]";
        }
    }

    Connection connect(ApprovedJobs.ApprovedJob job, BooleanSupplier switchedOn);
}
