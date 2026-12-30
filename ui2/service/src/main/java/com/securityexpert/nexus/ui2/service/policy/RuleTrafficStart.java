package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.Optional;

/** When the package of a stored policy was last installed; empty when that is not known. */
public interface RuleTrafficStart {

    Optional<Instant> lastInstall(String policyId);
}
