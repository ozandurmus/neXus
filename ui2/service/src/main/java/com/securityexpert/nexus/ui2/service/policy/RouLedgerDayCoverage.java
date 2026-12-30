package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;

/**
 * Which enrolled gateways one uploaded day covers (amendment sections 6.1, 6.4, 6.6; step L5, PO decision 2026-11-30 22:10).
 * The coverage key comes from the log's own gateway identities: a gateway is covered for the day exactly when at least one
 * row of that day's log names it. There is no manifest field and no operator selection. An enrolled gateway with no row that
 * day is {@link GatewayCoverage#UNKNOWN}: the log platform may simply not have received its traffic, so silence is never
 * "covered with no traffic" (UNKNOWN / fail-closed law). This replaces the "listed gateway with no rows is covered" sentence
 * of section 6.1.
 *
 * <p>A row's gateway value is an opaque presentation identity (identity law): it resolves to an enrolled device only through
 * the alias table the caller supplies, by exact equality (no trim, no case fold). A value with no confirmed alias, or an alias
 * to a device that is not enrolled, covers nothing and is only counted. An unreadable log yields no coverage for any gateway.
 * Parsing stays in memory: this class receives the distinct gateway values of the day and keeps only device ids and counters.</p>
 */
public final class RouLedgerDayCoverage {
    /** Coverage of one enrolled gateway on one day; there is deliberately no "covered, no traffic" word. */
    public enum GatewayCoverage { COVERED, UNKNOWN }

    /**
     * What one day yields. {@code byGateway} holds every enrolled device id (never a gateway value from the log).
     * {@code unresolvedValues} counts distinct log gateway values with no confirmed alias; {@code notEnrolledValues} counts
     * distinct values whose alias names a device outside the enrolled set. Neither count says which values they were.
     */
    public record Result(boolean readable, Map<String, GatewayCoverage> byGateway, int unresolvedValues, int notEnrolledValues) {
        /** The covered device ids in UTF-8 byte order; the gateway set of the upload registry row. */
        public List<String> coveredGateways() {
            List<String> covered = new ArrayList<>();
            byGateway.forEach((device, coverage) -> {
                if (coverage == GatewayCoverage.COVERED) covered.add(device);
            });
            return covered;
        }

        public boolean isCovered(String deviceId) {
            return byGateway.get(deviceId) == GatewayCoverage.COVERED;
        }
    }

    private RouLedgerDayCoverage() {}

    /**
     * @param enrolled the policy's enrolled device ids (section 6.6)
     * @param logGatewayValues the distinct gateway values found in the day's rows; ignored when {@code readable} is false
     * @param resolveAlias exact-equality lookup of a log value to a device id ({@code RouLedgerRepository#resolveAlias})
     * @param readable false when the log could not be read as a whole
     */
    public static Result derive(Set<String> enrolled, Collection<String> logGatewayValues,
            Function<String, Optional<String>> resolveAlias, boolean readable) {
        Objects.requireNonNull(enrolled, "enrolled");
        Objects.requireNonNull(logGatewayValues, "logGatewayValues");
        Objects.requireNonNull(resolveAlias, "resolveAlias");
        Map<String, GatewayCoverage> byGateway = new LinkedHashMap<>();
        for (String device : new TreeSet<>(enrolled)) byGateway.put(device, GatewayCoverage.UNKNOWN);
        if (!readable) return new Result(false, Collections.unmodifiableMap(byGateway), 0, 0);
        int unresolved = 0;
        int notEnrolled = 0;
        Set<String> values = new TreeSet<>();
        boolean sawNull = false;
        for (String value : logGatewayValues) {
            if (value == null) sawNull = true; // a row with no gateway value resolves to nothing: one unresolved value, no throw
            else values.add(value);
        }
        if (sawNull) unresolved++;
        for (String value : values) {
            Optional<String> device = resolveAlias.apply(value);
            if (device.isEmpty()) {
                unresolved++;
            } else if (!byGateway.containsKey(device.get())) {
                notEnrolled++;
            } else {
                byGateway.put(device.get(), GatewayCoverage.COVERED);
            }
        }
        return new Result(true, Collections.unmodifiableMap(byGateway), unresolved, notEnrolled);
    }

    /** What the rest of the rule-day contract says about one rule (6.4, 6.5), computed by the caller from snapshot and history. */
    public enum RuleLogSetting { LOGGED, OFF, UNKNOWN }

    /**
     * The one rule-day row of section 6.4. The section gives the conditions, not an order between failing ones; this method
     * reports the rule-level cause first (it does not depend on the upload): log off, log unknown, rule changed, then the
     * gateway causes: no enforcing gateway known, a missing enforcing gateway, then unattributable rows.
     * {@code COUNTER_COVERED} and {@code LOG_COUNTER_MISMATCH} need counter samples; see {@link RouCounterCoverage}.
     * {@code missingGateways} is the number of enforcing gateways the day does not cover, kept on every row.
     */
    public static CoverageRow ruleDay(Result day, String ruleKey, LocalDate ruleDay, Set<String> enforcing, RuleLogSetting log,
            boolean ruleChangedThatDay, boolean unattributableRowsOnEnforcing, SnapshotBasis basis) {
        int missing = 0;
        for (String device : enforcing) if (!day.isCovered(device)) missing++;
        CoverageWord word;
        if (log == RuleLogSetting.OFF) word = CoverageWord.NOT_LOGGED;
        else if (log == RuleLogSetting.UNKNOWN) word = CoverageWord.LOG_UNKNOWN;
        else if (ruleChangedThatDay) word = CoverageWord.RULE_CHANGED;
        else if (enforcing.isEmpty()) word = CoverageWord.LOG_UNKNOWN;
        else if (missing > 0) word = CoverageWord.PARTIAL_GATEWAYS;
        else if (unattributableRowsOnEnforcing) word = CoverageWord.DEGRADED;
        else word = CoverageWord.COVERED;
        return new CoverageRow(ruleKey, ruleDay, word, missing, basis);
    }
}
