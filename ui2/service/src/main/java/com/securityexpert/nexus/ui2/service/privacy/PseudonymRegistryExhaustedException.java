package com.securityexpert.nexus.ui2.service.privacy;

/**
 * No free pseudonym candidate is left for a raw key (PO decision 2026-11-30). The claim fails closed: reusing a
 * candidate that another raw key holds would make two real names read as one pseudonym. The message names the kind
 * only, never a raw key or a candidate value. Since PO decision 2026-12-17 the pseudonymizer offers a keyed overflow
 * name after the 315 word names, so a full word name space no longer reaches this refusal.
 */
public final class PseudonymRegistryExhaustedException extends IllegalStateException {

    public static final String CODE = "PSEUDONYM_REGISTRY_EXHAUSTED";

    public PseudonymRegistryExhaustedException(String kind) {
        super(CODE + ": no free pseudonym candidate for kind " + kind);
    }

    /**
     * Same refusal with two counts that tell an empty or short list (offered 0..few) from a full one (offered equals
     * held by other raw keys, as for a prefix whose whole name space is in use). Numbers only: no raw key, no candidate.
     */
    public PseudonymRegistryExhaustedException(String kind, int offered, int heldByOthers) {
        super(CODE + ": no free pseudonym candidate for kind " + kind
                + " (candidates offered " + offered + ", held by other raw keys " + heldByOthers + ")");
    }
}
