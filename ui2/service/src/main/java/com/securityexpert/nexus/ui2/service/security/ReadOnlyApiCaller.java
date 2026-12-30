package com.securityexpert.nexus.ui2.service.security;

import com.securityexpert.nexus.ui2.service.policy.TopologyController;

/**
 * The API account behind a request on the read-only API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md). The filter of that
 * port sets it as the request attribute {@link #ATTRIBUTE} after the key, the account and the source address were checked; a
 * client cannot set a request attribute.
 *
 * @param realNames {@code false}: the answer is masked like the one of aiview
 */
public record ReadOnlyApiCaller(String accountId, String keyId, boolean realNames) {

    public static final String ATTRIBUTE = TopologyController.MACHINE_ACCOUNT_ATTRIBUTE;

    /** The actor of the account; it has no role binding. */
    public String actor() {
        return "api:" + accountId;
    }
}
