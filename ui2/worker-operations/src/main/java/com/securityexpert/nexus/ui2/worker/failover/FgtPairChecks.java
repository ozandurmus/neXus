package com.securityexpert.nexus.ui2.worker.failover;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.HaStatus;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Observation;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Result;

/**
 * FortiGate two-member HA pair on per-unit ({@code ha-mgmt}) addresses, FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md
 * Amendment A1 (FROZEN, PO 2026-12-03 00:11): pure rules only, no I/O.
 *
 * <ul>
 * <li>The identity gates G1-G5, applied before any role logic: each member answers with its own recorded serial (G1), the
 *     two answering serials differ (G2), each member's own HA status lists exactly one Primary and one Secondary whose
 *     serials are the two answering serials (G3), both views name the same Primary (G4), and the V209 pair identity holds
 *     exactly these two serials (G5).</li>
 * <li>The combination rule for checks 1-9: each check is evaluated on each member's own observation; the pair result is
 *     PASS only if both PASS, FAIL if either FAILs, otherwise UNKNOWN (WARN for the information check when either warns),
 *     with {@code basis: BOTH_MEMBERS}.</li>
 * <li>The confirmation rule {@link #settled}: the former secondary's OWN address answers with its pinned serial and its own
 *     HA status lists it as Primary, and in the same pass the former primary's own address independently reports the same
 *     swapped roles. The former primary's report alone is never a confirmation.</li>
 * </ul>
 *
 * Serials stay in memory and are compared with exact string equality only (AGENTS.md identity law); results carry derived
 * evidence only (MATCH / MISMATCH / MISSING / AMBIGUOUS, booleans, counts).
 */
final class FgtPairChecks {
    private FgtPairChecks() {}

    static final String BASIS = FgtFailoverChecks.BOTH_MEMBERS;
    /** Check 11 of a pair: the new roles were observed directly on both members' own addresses. */
    static final String DIRECT_BASIS = "BOTH_MEMBERS_DIRECT";
    /** PO 2026-12-03 item 2: a FortiGate switch within ha-uptime-diff-margin is a warning, never a refusal. */
    static final String MARGIN_WARNING = "UPTIME_MARGIN_NOT_ELAPSED";
    /** FortiOS's documented default of ha-uptime-diff-margin, used only when the configuration does not report one. */
    static final long DEFAULT_MARGIN_SECONDS = 300;

    /** One member's own read: its device id, its observation and the serial Overwatch recorded for it. */
    record MemberView(String deviceId, Observation observation, Optional<String> recordedSerial) {
        Optional<String> answering() {
            return observation == null ? Optional.empty() : observation.answeringSerial();
        }
    }

    /** The roles of one pass, resolved from the members' own views; serials in memory only. */
    record Roles(String primaryDeviceId, String primarySerial, String secondaryDeviceId, String secondarySerial) {}

    /** The verdict of G1-G5: PASS with the roles, or the first refusal (FAIL / UNKNOWN) with its reason. */
    record Identity(String status, String reason, Map<String, Object> evidence, Optional<Roles> roles) {
        boolean pass() { return FgtFailoverChecks.PASS.equals(status); }
        Result asCheck() { return new Result(1, status, reason, evidence); }
    }

    private static Identity refuse(String status, String reason, Object... pairs) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) evidence.put((String) pairs[i], pairs[i + 1]);
        evidence.put("basis", BASIS);
        return new Identity(status, reason, evidence, Optional.empty());
    }

    /** G1-G5 in order; the first gate that does not hold decides. */
    static Identity identity(MemberView a, MemberView b, Optional<HaPairIdentity> recorded) {
        // G1: each member's own address answers with that device's recorded serial.
        for (MemberView m : List.of(a, b)) {
            if (m.recordedSerial().isEmpty() || m.recordedSerial().get().isBlank())
                return refuse(FgtFailoverChecks.UNKNOWN, "RECORDED_SERIAL_MISSING", "identity", "MISSING");
            if (m.answering().isEmpty())
                return refuse(FgtFailoverChecks.UNKNOWN, "ANSWERING_UNIT_NOT_IDENTIFIED", "identity", "MISSING");
            if (!m.answering().get().equals(m.recordedSerial().get()))
                return refuse(FgtFailoverChecks.FAIL, "IDENTITY_MISMATCH", "identity", "MISMATCH");
        }
        String sa = a.answering().get(), sb = b.answering().get();
        // G2: two addresses, two units.
        if (sa.equals(sb)) return refuse(FgtFailoverChecks.FAIL, "SAME_UNIT_ON_BOTH_ADDRESSES", "identity", "AMBIGUOUS");
        // G3: each member's own HA status lists exactly the two answering units, one Primary and one Secondary.
        Set<String> answering = Set.of(sa, sb);
        List<FgtFailoverExecutionJobExecutor.Pair> views = new ArrayList<>();
        for (MemberView m : List.of(a, b)) {
            HaStatus ha = m.observation() == null ? null : m.observation().ha();
            if (ha == null || !ha.recognised())
                return refuse(FgtFailoverChecks.UNKNOWN, "PEER_NOT_CORROBORATED", "identity", "MATCH", "peerCorroborated", "UNKNOWN");
            Optional<FgtFailoverExecutionJobExecutor.Pair> pair = FgtFailoverExecutionJobExecutor.pair(ha);
            if (pair.isEmpty() || !Set.of(pair.get().primary(), pair.get().secondary()).equals(answering))
                return refuse(FgtFailoverChecks.FAIL, "PEER_NOT_CORROBORATED", "identity", "MATCH", "peerCorroborated", false);
            views.add(pair.get());
        }
        // G4: both views name the same Primary.
        if (!views.get(0).primary().equals(views.get(1).primary()))
            return refuse(FgtFailoverChecks.UNKNOWN, "ROLE_VIEWS_DISAGREE", "identity", "MATCH", "peerCorroborated", true,
                "rolesAgree", false);
        // G5: the recorded pair identity holds exactly these two serials.
        if (recorded.isEmpty())
            return refuse(FgtFailoverChecks.UNKNOWN, "PAIR_IDENTITY_NOT_RECORDED", "identity", "MATCH", "pairIdentity", "MISSING");
        if (!Set.of(recorded.get().serialLow(), recorded.get().serialHigh()).equals(answering))
            return refuse(FgtFailoverChecks.FAIL, "PAIR_IDENTITY_MISMATCH", "identity", "MATCH", "pairIdentity", "MISMATCH");
        String primary = views.get(0).primary();
        MemberView p = sa.equals(primary) ? a : b, s = p == a ? b : a;
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("identity", "MATCH");
        evidence.put("peerCorroborated", true);
        evidence.put("rolesAgree", true);
        evidence.put("pairIdentity", "MATCH");
        evidence.put("basis", BASIS);
        return new Identity(FgtFailoverChecks.PASS, "PAIR_IDENTITY_OK", evidence,
            Optional.of(new Roles(p.deviceId(), p.answering().get(), s.deviceId(), s.answering().get())));
    }

    /** Checks 1-9 of the pair: each member's own checks combined, check 1 carrying the identity gates. */
    static List<Result> evaluate(MemberView a, MemberView b, Identity identity) {
        List<Result> first = FgtFailoverChecks.evaluate(a.observation(), a.recordedSerial(), false);
        List<Result> second = FgtFailoverChecks.evaluate(b.observation(), b.recordedSerial(), false);
        List<Result> out = new ArrayList<>();
        for (int i = 0; i < first.size(); i++) {
            Result combined = combine(first.get(i), second.get(i));
            if (combined.check() == 1) combined = withIdentity(combined, identity);
            if (combined.check() == 8) combined = withHaMgmt(combined, a, b);
            out.add(combined);
        }
        return out;
    }

    /** PASS only if both PASS; FAIL if either FAILs; WARN when either warns and neither fails nor is unknown; else UNKNOWN. */
    static Result combine(Result a, Result b) {
        if (a.check() != b.check()) throw new IllegalArgumentException("checks differ");
        String sa = a.status(), sb = b.status();
        Result lead;
        String status;
        if (FgtFailoverChecks.FAIL.equals(sa) || FgtFailoverChecks.FAIL.equals(sb)) {
            status = FgtFailoverChecks.FAIL;
            lead = FgtFailoverChecks.FAIL.equals(sa) ? a : b;
        } else if (FgtFailoverChecks.PASS.equals(sa) && FgtFailoverChecks.PASS.equals(sb)) {
            status = FgtFailoverChecks.PASS;
            lead = a;
        } else if (passOrWarn(sa) && passOrWarn(sb)) {
            status = FgtFailoverChecks.WARN;
            lead = FgtFailoverChecks.WARN.equals(sa) ? a : b;
        } else {
            status = FgtFailoverChecks.UNKNOWN;
            lead = !FgtFailoverChecks.PASS.equals(sa) && !FgtFailoverChecks.WARN.equals(sa) ? a : b;
        }
        Map<String, Object> evidence = new LinkedHashMap<>(lead.evidence());
        evidence.put("basis", BASIS);
        return new Result(lead.check(), status, lead.reason(), evidence);
    }

    private static boolean passOrWarn(String status) {
        return FgtFailoverChecks.PASS.equals(status) || FgtFailoverChecks.WARN.equals(status);
    }

    /** Check 1: an identity refusal that FAILs comes first, then a combined FAIL, then an identity UNKNOWN. */
    private static Result withIdentity(Result combined, Identity identity) {
        if (identity.pass()) {
            if (!FgtFailoverChecks.PASS.equals(combined.status())) return combined;
            Map<String, Object> evidence = new LinkedHashMap<>(combined.evidence());
            evidence.putAll(identity.evidence());
            return new Result(1, combined.status(), combined.reason(), evidence);
        }
        if (FgtFailoverChecks.FAIL.equals(identity.status())) return identity.asCheck();
        if (FgtFailoverChecks.FAIL.equals(combined.status())) return combined;
        return identity.asCheck();
    }

    /** Check 8 carries ha-mgmt-status of both members as information (PO 2026-12-03 item 3): never a precondition. */
    private static Result withHaMgmt(Result combined, MemberView a, MemberView b) {
        if (!FgtFailoverChecks.PASS.equals(combined.status())) return combined;
        Object first = FgtFailoverChecks.haMgmtEnabled(a.observation() == null ? null : a.observation().config());
        Object second = FgtFailoverChecks.haMgmtEnabled(b.observation() == null ? null : b.observation().config());
        Map<String, Object> evidence = new LinkedHashMap<>(combined.evidence());
        evidence.put("haMgmtEnabled", first.equals(second) ? first : FgtFailoverChecks.UNKNOWN);
        return new Result(8, combined.status(), combined.reason(), evidence);
    }

    /**
     * One poll pass after the write. Settled only when, in the same pass, the former secondary's OWN address answers with its
     * pinned serial and its own HA status lists it as Primary and the former primary as Secondary (mode A-P, health OK, both
     * in-sync), AND the former primary's own address answers with its pinned serial and independently reports the same
     * swapped roles. Either side missing, or the views disagreeing, is not settled.
     */
    static boolean settled(HaStatus formerSecondaryView, Optional<String> formerSecondaryAnswering, HaStatus formerPrimaryView,
            Optional<String> formerPrimaryAnswering, Roles before) {
        var pre = new FgtFailoverExecutionJobExecutor.Pair(before.primarySerial(), before.secondarySerial());
        return FgtFailoverExecutionJobExecutor.settled(formerSecondaryView, formerSecondaryAnswering, pre)
            && formerPrimaryAnswering.isPresent() && formerPrimaryAnswering.get().equals(before.primarySerial())
            && swappedView(formerPrimaryView, before);
    }

    /** The view lists the former secondary as Primary and the former primary as Secondary, A-P, health OK, both in-sync. */
    static boolean swappedView(HaStatus view, Roles before) {
        Optional<FgtFailoverExecutionJobExecutor.Pair> now = FgtFailoverExecutionJobExecutor.pair(view);
        if (now.isEmpty() || !now.get().primary().equals(before.secondarySerial()) || !now.get().secondary().equals(before.primarySerial()))
            return false;
        if (view.health() == null || !view.health().equalsIgnoreCase("OK") || !"A-P".equals(view.mode())) return false;
        return Boolean.TRUE.equals(view.inSync().get(before.primarySerial())) && Boolean.TRUE.equals(view.inSync().get(before.secondarySerial()));
    }

    /**
     * PO 2026-12-03 item 2 (warn, never refuse): check 8 says so when a FortiGate switch was dispatched on either member less
     * than ha-uptime-diff-margin ago (Overwatch's own ledger time). The status never changes; nothing is refused.
     */
    static Result withMarginWarning(Result check8, Optional<Long> secondsSinceDispatch, Optional<Long> marginSeconds) {
        if (check8.check() != 8 || secondsSinceDispatch.isEmpty()) return check8;
        long margin = marginSeconds.orElse(DEFAULT_MARGIN_SECONDS);
        if (secondsSinceDispatch.get() >= margin) return check8;
        Map<String, Object> evidence = new LinkedHashMap<>(check8.evidence());
        evidence.put("recentSwitchWithinMargin", true);
        evidence.put("warning", MARGIN_WARNING);
        return new Result(8, check8.status(), check8.reason(), evidence);
    }
}
