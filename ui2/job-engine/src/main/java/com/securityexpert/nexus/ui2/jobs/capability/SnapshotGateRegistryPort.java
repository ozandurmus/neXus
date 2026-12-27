package com.securityexpert.nexus.ui2.jobs.capability;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;

/**
 * A gate registry that can answer a whole list read from one query. A snapshot is for the one request that took it:
 * dispatch and admission keep using the live port, so a sign-off change is never served from an earlier read.
 */
public interface SnapshotGateRegistryPort extends GateRegistryPort {

    /** The registry as read now, in one query; its {@code findByCanonicalKey} answers from memory. */
    GateRegistryPort snapshot();
}
