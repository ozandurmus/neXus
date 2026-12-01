package com.securityexpert.nexus.ui2.service.privacy;

/**
 * Every candidate pseudonym of one kind is already held by another raw key. The registry fails closed: it never
 * answers with a guessed or colliding pseudonym, and callers must not turn this into a masked fallback word. The
 * message carries the kind only, never the raw key or a candidate.
 */
public final class PseudonymRegistryExhaustedException extends RuntimeException {

    private final String kind;

    public PseudonymRegistryExhaustedException(String kind) {
        super("pseudonym registry exhausted for kind " + kind);
        this.kind = kind;
    }

    public String kind() {
        return kind;
    }
}
