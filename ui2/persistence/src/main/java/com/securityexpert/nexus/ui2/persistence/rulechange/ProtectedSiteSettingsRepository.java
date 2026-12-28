package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The one stored set of protected sites of rule change jobs (docs/design/RULE_CHANGE_PROTECTED_SITES_2026_12_29.md): the
 * IPAM locations and the extra IPv4 networks whose rules are warned about before they are disabled or deleted. No row
 * means nothing is protected. {@code toString} prints no location and no network.
 */
public interface ProtectedSiteSettingsRepository {

    /** {@code revision} is the version a write has to name; it starts at 1. */
    record Stored(List<String> locations, List<String> extraNetworks, int revision, String reason, String changedBy,
            Instant changedAt) {
        public Stored {
            locations = List.copyOf(locations);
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
    boolean save(List<String> locations, List<String> extraNetworks, int readRevision, String reason, String actor);
}
