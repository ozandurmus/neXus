package com.securityexpert.nexus.ui2.persistence.device;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The installed policy of one Check Point virtual system as one member read it (GI-1,
 * {@code CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME_DELIVERY_NOTE_2026_12_30.md}). {@code context} is the VSID exactly as the
 * member's inventory run lists it (opaque decimal text). A read that did not give a value keeps the field empty and says
 * why in {@code unknownReason}; the value of VS 0 is never put here. {@code observedAt} is set by the store.
 */
public record VirtualSystemPolicyInstall(String context, Optional<String> policyName, Optional<String> installedAtText,
        Optional<Instant> installedAt, Optional<String> unknownReason, Optional<Instant> observedAt) {

    public VirtualSystemPolicyInstall {
        Objects.requireNonNull(context, "context");
        Objects.requireNonNull(policyName, "policyName");
        Objects.requireNonNull(installedAtText, "installedAtText");
        Objects.requireNonNull(installedAt, "installedAt");
        Objects.requireNonNull(unknownReason, "unknownReason");
        Objects.requireNonNull(observedAt, "observedAt");
    }
}
