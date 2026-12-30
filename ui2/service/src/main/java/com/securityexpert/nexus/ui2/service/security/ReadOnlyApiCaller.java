package com.securityexpert.nexus.ui2.service.security;

import java.util.Set;

import com.securityexpert.nexus.ui2.service.policy.TopologyController;

/**
 * The API account behind a request on the read-only API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md). The filter of that
 * port sets it as the request attribute {@link #ATTRIBUTE} after the key, the account and the source address were checked; a
 * client cannot set a request attribute.
 *
 * @param realNames {@code false}: the answer is masked like the one of aiview
 * @param features  what the account may read, from the row that was read for this request; empty opens nothing
 */
public record ReadOnlyApiCaller(String accountId, String keyId, boolean realNames, Set<ReadOnlyApiRoutes.Feature> features) {

    public static final String ATTRIBUTE = TopologyController.MACHINE_ACCOUNT_ATTRIBUTE;

    public ReadOnlyApiCaller {
        features = features == null ? Set.of() : Set.copyOf(features);
    }

    /** Whether the feature of the route is chosen for the account. */
    public boolean mayRead(ReadOnlyApiRoutes.Route route) {
        return features.contains(route.feature());
    }

    /** The actor of the account; it has no role binding. */
    public String actor() {
        return "api:" + accountId;
    }
}
