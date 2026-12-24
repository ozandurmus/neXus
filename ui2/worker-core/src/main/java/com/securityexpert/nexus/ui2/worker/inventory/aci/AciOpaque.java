package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.util.Objects;

/**
 * A text of an APIC answer that names the estate (a {@code dn} or {@code tDn}, an object name, an address). It is held in memory
 * for joins and for the storage step that hashes, pseudonymizes or masks it; it never prints, so no log, exception message or
 * record dump carries it. Compared byte for byte (identity law).
 */
public final class AciOpaque {
    private final String text;

    AciOpaque(String text) { this.text = Objects.requireNonNull(text); }

    /** The raw text: only for keyed hashing, masking and in-memory comparison. */
    public String raw() { return text; }

    @Override public boolean equals(Object other) {
        return other instanceof AciOpaque opaque && opaque.text.equals(text);
    }

    @Override public int hashCode() { return text.hashCode(); }

    @Override public String toString() { return "AciOpaque[*]"; }
}
