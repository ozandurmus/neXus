package com.securityexpert.nexus.ui2.persistence.device;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The installed policy of one Check Point virtual system as one member read it (GI-1,
 * {@code CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME_DELIVERY_NOTE_2026_12_30.md}). {@code context} is the VSID exactly as the
 * member's inventory run lists it (opaque decimal text). A read that did not give a value keeps the field empty and says
 * why in {@code unknownReason}; the value of VS 0 is never put here. {@code observedAt} is set by the store.
 *
 * <p>{@code cutPolicyName} is the visible start of a policy name that the {@code vsx stat -v} table printed cut off and no
 * other read completed, without the ellipsis. It is never a policy name: {@code policyName} stays empty, and the install
 * time of that row is kept beside it. It is a real name and leaves the server in no answer, log or error text.</p>
 */
public record VirtualSystemPolicyInstall(String context, Optional<String> policyName, Optional<String> installedAtText,
        Optional<Instant> installedAt, Optional<String> unknownReason, Optional<Instant> observedAt,
        Optional<String> cutPolicyName) {

    public VirtualSystemPolicyInstall {
        Objects.requireNonNull(context, "context");
        Objects.requireNonNull(policyName, "policyName");
        Objects.requireNonNull(installedAtText, "installedAtText");
        Objects.requireNonNull(installedAt, "installedAt");
        Objects.requireNonNull(unknownReason, "unknownReason");
        Objects.requireNonNull(observedAt, "observedAt");
        Objects.requireNonNull(cutPolicyName, "cutPolicyName");
    }

    /** A read with no cut name. */
    public VirtualSystemPolicyInstall(String context, Optional<String> policyName, Optional<String> installedAtText,
            Optional<Instant> installedAt, Optional<String> unknownReason, Optional<Instant> observedAt) {
        this(context, policyName, installedAtText, installedAt, unknownReason, observedAt, Optional.empty());
    }
}
