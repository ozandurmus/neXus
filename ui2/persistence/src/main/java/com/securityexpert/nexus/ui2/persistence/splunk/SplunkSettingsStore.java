package com.securityexpert.nexus.ui2.persistence.splunk;

import java.util.Optional;

/** The one Splunk connection (V471). The token is not here: only the reference into the credential store. */
public interface SplunkSettingsStore {

    /** {@code userName} is a label of whose token it is. {@code cpIndex} and {@code cpSourceType}: the Check Point logs. */
    record Settings(String host, int port, boolean enabled, String userName, String cpIndex, String cpSourceType,
            String credentialReferenceId) {
        @Override public String toString() {
            return "Settings[redacted]";
        }
    }

    Optional<Settings> settings();

    void save(String actor, Settings settings);
}
