package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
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
    public static final ExpirySkip NONE = new ExpirySkip(null, com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON);

    private final Instant asOf;
    private final Duration horizon;

    private ExpirySkip(Instant asOf, Duration horizon) { this.asOf = asOf; this.horizon = horizon; }

    /** Leave out a rule whose schedules are all proven expired at {@code asOf} (the request's time); "expiring" uses the default horizon. */
    public static ExpirySkip at(Instant asOf) { return at(asOf, com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON); }

    /** As {@link #at(Instant)} with the request's expiring horizon (the stored setting, read once per request): the rows then judge "expiring" with it and state it. */
    public static ExpirySkip at(Instant asOf, Duration horizon) {
        return new ExpirySkip(Objects.requireNonNull(asOf, "asOf"), Objects.requireNonNull(horizon, "horizon"));
    }

    /** True when rules are left out for an expired schedule. */
    public boolean active() { return asOf != null; }

    /** The instant schedules are judged at; only valid when {@link #active()}. */
    public Instant asOf() {
        if (asOf == null) throw new IllegalStateException("no expiry skip: there is no instant");
        return asOf;
    }

    /** How far ahead a schedule end counts as "expiring" in the rows of this evaluation; the default 14 days unless the caller passed one. */
    public Duration horizon() { return horizon; }

    @Override public boolean equals(Object other) { return other instanceof ExpirySkip s && Objects.equals(asOf, s.asOf) && horizon.equals(s.horizon); }
    @Override public int hashCode() { return Objects.hash(asOf, horizon); }
    @Override public String toString() { return asOf == null ? "ExpirySkip.NONE" : "ExpirySkip.at(" + asOf + ", " + horizon + ")"; }
}
