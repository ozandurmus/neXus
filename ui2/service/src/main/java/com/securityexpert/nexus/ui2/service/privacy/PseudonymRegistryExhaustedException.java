package com.securityexpert.nexus.ui2.service.privacy;

/**
 * No free pseudonym candidate is left for a raw key (PO decision 2026-11-30). The claim fails closed: reusing a
 * candidate that another raw key holds would make two real names read as one pseudonym. The message names the kind
 * only, never a raw key or a candidate value.
 */
public final class PseudonymRegistryExhaustedException extends IllegalStateException {

    public static final String CODE = "PSEUDONYM_REGISTRY_EXHAUSTED";

    public PseudonymRegistryExhaustedException(String kind) {
        super(CODE + ": no free pseudonym candidate for kind " + kind);
    }
}
