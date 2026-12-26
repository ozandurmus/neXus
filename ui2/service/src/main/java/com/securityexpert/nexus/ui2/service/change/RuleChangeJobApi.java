package com.securityexpert.nexus.ui2.service.change;

import java.util.List;
import java.util.Map;

/**
 * The request and answer shapes of the rule change jobs (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md, states up to
 * the check: DRAFT, CHECKED, CANCELLED). Nothing here contacts or writes to a manager or a device.
 *
 * <pre>
 * GET  /api/v2/change/rule-jobs                       JobList
 * POST /api/v2/change/rule-jobs                       JobRequest  -> JobView (201)
 * GET  /api/v2/change/rule-jobs/{jobId}               JobView
 * PUT  /api/v2/change/rule-jobs/{jobId}               JobRequest  -> JobView (list or settings; new digest)
 * POST /api/v2/change/rule-jobs/{jobId}/ticks         TickRequest -> JobView
 * POST /api/v2/change/rule-jobs/{jobId}/cancel        (no body)   -> JobView
 * GET  /api/v2/change/rule-jobs/{jobId}/export.xlsx   the selected rules in the columns of the present scripts
 * </pre>
 *
 * Errors are {@code {"error": code}}: 400 for a list, name, action or setting that cannot be taken, 404 JOB_NOT_FOUND,
 * 409 JOB_CANCELLED or CHANGED_MEANWHILE. security_admin and operation_admin prepare; aiview reads masked answers only.
 */
public final class RuleChangeJobApi {

    private RuleChangeJobApi() {
    }

    /**
     * Every field may be left out; the default and range stand in the contract. {@code description}: left out means the
     * default text, empty means none. {@code afterBatch}: {@code GO_ON} or {@code WAIT}. {@code startAt}: UTC instant, left
     * out means now.
     */
    public record SettingsRequest(Integer firstBatch, Integer rulesPerCommit, String description, String afterBatch,
            Integer commitWaitMinutes, Integer stopAfterFailures, String startAt) {
    }

    /**
     * {@code action}: {@code DISABLE} or {@code DELETE}. {@code lines}: one rule UID, rule name or {@code #number} each.
     * {@code candidateId}: the chosen policy. {@code listMadeAt}: date or UTC instant the list was made; left out, traffic
     * since the list is not evaluated.
     */
    public record JobRequest(String name, String action, List<String> lines, String candidateId, String listMadeAt,
            SettingsRequest settings) {
    }

    /** {@code warningClass}: one of the words of {@link JobView#warnings()}; {@code ticked}: its rules join the job. */
    public record TickRequest(String warningClass, Boolean ticked) {
    }

    public record Settings(int firstBatch, int rulesPerCommit, String description, String afterBatch, int commitWaitMinutes,
            int stopAfterFailures, String startAt) {
    }

    public record JobSummary(String jobId, String name, String action, String state, int lineCount, int selectedRules,
            int partCount, String digest, String createdAt, String updatedAt, String checkedAt) {
    }

    /** Newest first; {@code more}: jobs not listed. */
    public record JobList(List<JobSummary> jobs, int more) {
    }

    /** One policy of the job. {@code target}: the device group or domain. {@code collectedAt}: age of the stored policy. */
    public record PartView(int partNo, String policyId, String vendor, String managerId, String manager, String target,
            String policy, String collectedAt, boolean complete, String delivery, int rules, int selectedRules) {
    }

    /** One rule column: {@code count} objects; {@code names} null when withheld (aiview) or not known. */
    public record Cell(int count, List<String> names, boolean negated) {
    }

    /**
     * One input line. {@code result}: WILL_CHANGE, ALREADY_DISABLED, NEEDS_A_LOOK, NOT_FOUND, FOUND_IN_SEVERAL,
     * NUMBER_NEEDS_POLICY, DUPLICATE_LINE or OUT_OF_SCOPE (then {@code reason}). {@code selected}: the rule is part of the
     * job and of its digest. A null {@code lastHit} with a null {@code hits} means traffic is not known.
     */
    public record ItemView(int line, String text, String kind, String result, String reason, Integer duplicateOf,
            Integer partNo, String uid, String name, String layer, String rulebase, Integer position, Boolean enabled,
            String action, Cell source, Cell destination, Cell service, Long hits, String lastHit, String hitsCollectedAt,
            List<String> alsoInPolicies, String contentDigest, List<String> warnings, boolean selected) {
    }

    /** A policy that holds lines of the list, for the person to choose. */
    public record CandidateView(String candidateId, String policyId, String vendor, String managerId, String manager,
            String target, String policy, int lineCount, Boolean complete, String delivery) {
    }

    /**
     * Palo Alto figures from the measured constants; {@code checkPoint} is {@code NOT_MEASURED_YET} when the job holds Check
     * Point rules, else null.
     */
    public record Estimate(int paloAltoRules, int paloAltoCommits, int paloAltoMinSeconds, int paloAltoMaxSeconds,
            int checkPointRules, String checkPoint) {
    }

    /**
     * {@code results}: lines per result word. {@code warnings}: rules per warning class (BLOCKING, SHARED,
     * OPENS_INLINE_LAYER, TRAFFIC_SINCE_LIST, STILL_ENABLED, STATE_NOT_KNOWN), ticked or not.
     * {@code trafficNotKnown}: rules of the job without any stored hit counter.
     */
    public record JobView(String jobId, String name, String action, String state, String digest, String createdAt,
            String updatedAt, String checkedAt, String cancelledAt, String listMadeAt, String chosenCandidateId,
            Settings settings, List<String> tickedClasses, int lineCount, int selectedRules, Map<String, Integer> results,
            Map<String, Integer> warnings, boolean trafficSinceListEvaluated, int trafficNotKnown, List<PartView> parts,
            List<ItemView> items, List<CandidateView> candidates, Estimate estimate) {
    }
}
