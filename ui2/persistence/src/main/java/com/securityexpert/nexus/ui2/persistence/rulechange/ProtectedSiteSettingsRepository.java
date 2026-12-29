package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The one stored set of extra protected networks of rule change jobs
 * (docs/design/RULE_CHANGE_PROTECTED_SITES_2026_12_29.md): IPv4 networks protected in addition to those of the protected
 * sites, which are chosen in the policy schedule settings. No row means no extra network. {@code toString} prints no
 * network.
 */
public interface ProtectedSiteSettingsRepository {

    /** {@code revision} is the version a write has to name; it starts at 1. */
    record Stored(List<String> extraNetworks, int revision, String reason, String changedBy, Instant changedAt) {
        public Stored {
            extraNetworks = List.copyOf(extraNetworks);
        }

        @Override
        public String toString() {
            return "Stored[revision=" + revision + "]";
        }
    }

    Optional<Stored> current();

    /**
     * Writes exactly what is given. {@code readRevision} is 0 when nothing was stored at the read; false means another
     * write came in between and nothing was changed.
     */
    boolean save(List<String> extraNetworks, int readRevision, String reason, String actor);
}
