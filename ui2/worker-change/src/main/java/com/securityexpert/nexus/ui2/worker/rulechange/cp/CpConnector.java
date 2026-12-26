package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;

/**
 * The client of a job's manager for one domain, the account of its credential and what the job's records know of the
 * domain; built by the program's wiring.
 */
@FunctionalInterface
public interface CpConnector {

    /**
     * @param password       read once for one sign-in and overwritten after it
     * @param packageOfLayer the name of the policy package the rules of a layer were listed in, from the job's records
     */
    record Connection(CpRuleChangeClient client, String account, char[] password,
            Function<String, Optional<String>> packageOfLayer) {
        public Connection {
            Objects.requireNonNull(client, "client");
            Objects.requireNonNull(account, "account");
            Objects.requireNonNull(password, "password");
            Objects.requireNonNull(packageOfLayer, "packageOfLayer");
        }

        @Override
        public String toString() {
            return "Connection[redacted]";
        }
    }

    Connection connect(ApprovedJobs.ApprovedJob job, String domain);
}
