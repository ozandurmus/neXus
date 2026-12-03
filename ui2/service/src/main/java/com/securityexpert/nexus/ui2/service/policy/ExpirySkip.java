package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.Objects;

/**
 * Whether a rule evaluation leaves out a rule whose schedules are proven expired, and the instant that proof is judged at.
 * There is no default and no hidden clock: every caller says which it wants. A live lookup or trace passes the request
 * time ({@link #at}); an evaluation of historical traffic (offline log analysis, cutover assessment) passes {@link #NONE},
 * because a rule that ended after a log row was written was still in force when the row was written.
 */
public final class ExpirySkip {
    /** No rule is left out for its schedule: every enabled rule is evaluated, as it was before expiry skipping existed. */
    public static final ExpirySkip NONE = new ExpirySkip(null);

    private final Instant asOf;

    private ExpirySkip(Instant asOf) { this.asOf = asOf; }

    /** Leave out a rule whose schedules are all proven expired at {@code asOf} (the request's time). */
    public static ExpirySkip at(Instant asOf) { return new ExpirySkip(Objects.requireNonNull(asOf, "asOf")); }

    /** True when rules are left out for an expired schedule. */
    public boolean active() { return asOf != null; }

    /** The instant schedules are judged at; only valid when {@link #active()}. */
    public Instant asOf() {
        if (asOf == null) throw new IllegalStateException("no expiry skip: there is no instant");
        return asOf;
    }

    @Override public boolean equals(Object other) { return other instanceof ExpirySkip s && Objects.equals(asOf, s.asOf); }
    @Override public int hashCode() { return Objects.hashCode(asOf); }
    @Override public String toString() { return asOf == null ? "ExpirySkip.NONE" : "ExpirySkip.at(" + asOf + ")"; }
}
