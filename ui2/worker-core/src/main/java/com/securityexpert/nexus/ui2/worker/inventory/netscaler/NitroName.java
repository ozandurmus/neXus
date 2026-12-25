package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

/**
 * An object name exactly as the unit wrote it (identifiers are opaque: no trimming or case folding). Held in memory only, to
 * join rows and to be sealed before storage; it never prints itself.
 */
public record NitroName(String identity) {

    public NitroName {
        if (identity == null || identity.isEmpty()) throw new IllegalArgumentException("a name is not empty");
    }

    @Override public String toString() {
        return "NitroName[redacted]";
    }
}
