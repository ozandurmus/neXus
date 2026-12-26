package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.policy.RuleComparison;

/**
 * One access rule as {@code show-access-rule} (or the answer of a change) shows it. {@code contentDigest} covers what the
 * rule matches and does, over resolved UIDs; {@code enabled} and {@code comments} are not in it and are compared by the
 * caller as their own fields, so the digest stays the same before and after a disable. {@code stored} is the full copy.
 */
public record CpRule(String uid, String name, boolean enabled, String comments, String layerUid, CpLockState lock,
        String inlineLayerUid, String contentDigest, CpStoredRule stored) {

    public CpRule {
        Objects.requireNonNull(uid, "uid");
        Objects.requireNonNull(comments, "comments");
        Objects.requireNonNull(layerUid, "layerUid");
        Objects.requireNonNull(lock, "lock");
        Objects.requireNonNull(contentDigest, "contentDigest");
        Objects.requireNonNull(stored, "stored");
    }

    /**
     * The digest an approval binds ({@link RuleComparison}), from the manager's answer; empty when an object, the action or
     * another part of it has no readable name. {@link #contentDigest()} is for what a run compares with its own earlier
     * read.
     */
    public Optional<String> comparisonDigest() {
        return CpComparison.of(this).map(RuleComparison::digest);
    }

    /** Present when the rule opens an inline layer; such a rule is never deleted. */
    public Optional<String> inlineLayer() {
        return Optional.ofNullable(inlineLayerUid);
    }

    @Override
    public String toString() {
        return "CpRule[enabled=" + enabled + ", lock=" + lock + "]";
    }
}
