package com.securityexpert.nexus.ui2.service.security;

import java.util.Set;
import java.util.function.Predicate;

import jakarta.servlet.http.HttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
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

    /** Set on a request that asked for a device of a kind the account may not read; it is answered as an unknown device. */
    public static final String HIDDEN_DEVICE_ATTRIBUTE = "ui2.gate.apiHiddenDevice";

    /** Whether a feature that opens the route is chosen for the account. */
    public boolean mayRead(ReadOnlyApiRoutes.Route route) {
        return features.stream().anyMatch(route::openedBy);
    }

    /**
     * Whether a device of this vendor is covered by a chosen feature: the Generic Devices are {@code OTHER_DEVICES}, every
     * other device is {@code FIREWALLS}. The same rule ({@link GenericDevices}) separates the two device lists.
     */
    public boolean mayReadKind(String vendorHint) {
        return features.contains(GenericDevices.isGeneric(vendorHint)
                ? ReadOnlyApiRoutes.Feature.OTHER_DEVICES : ReadOnlyApiRoutes.Feature.FIREWALLS);
    }

    /**
     * The vendors whose devices the request may read. Every request without an API account (people, port 8080) reads all of
     * them. A {@code false} answer marks the request, so that the usage record says why the device was not found.
     */
    public static Predicate<String> readableKinds(HttpServletRequest request) {
        if (!(request.getAttribute(ATTRIBUTE) instanceof ReadOnlyApiCaller caller)) return vendor -> true;
        return vendor -> {
            if (caller.mayReadKind(vendor)) return true;
            request.setAttribute(HIDDEN_DEVICE_ATTRIBUTE, true);
            return false;
        };
    }

    /** The actor of the account; it has no role binding. */
    public String actor() {
        return "api:" + accountId;
    }
}
