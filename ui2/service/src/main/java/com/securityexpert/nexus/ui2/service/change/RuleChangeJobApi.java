package com.securityexpert.nexus.ui2.service.change;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The request and answer shapes of the rule change jobs (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md, states up to
 * the check: DRAFT, CHECKED, CANCELLED). Nothing here contacts or writes to a manager or a device.
 *
 * <pre>
 * GET  /api/v2/change/rule-jobs                       JobList
 * POST /api/v2/change/rule-jobs                       JobRequest  -> JobView (201)
 * GET  /api/v2/change/rule-jobs/{jobId}               JobView; a job that writes new rules answers with {@code write}
 * PUT  /api/v2/change/rule-jobs/{jobId}               JobRequest  -> JobView (list or settings; new digest)
 * POST /api/v2/change/rule-jobs/{jobId}/ticks         TickRequest -> JobView
 * POST /api/v2/change/rule-jobs/{jobId}/cancel        (no body)   -> JobView
 * GET  /api/v2/change/rule-jobs/{jobId}/export.xlsx   the selected rules in the columns of the present scripts
 * GET  /api/v2/change/rule-jobs/{jobId}/approval?credentialReferenceId=  ApprovalPreview: what an approval would need
 * POST /api/v2/change/rule-jobs/{jobId}/approve       ApproveRequest  -> RunView            security_admin
 * GET  /api/v2/change/rule-jobs/{jobId}/run           RunView: the watch screen; job live lines: the engine job id
 * POST /api/v2/change/rule-jobs/{jobId}/decisions     DecisionRequest -> RunView            security_admin
 * POST /api/v2/change/rule-jobs/{jobId}/follow-ups    FollowUpRequest -> JobView (201)      from the PROVEN rules only;
 *      a checked write job: REHEARSAL or REAL_RUN makes the job of the other kind and cancels this one
 * GET  /api/v2/change/rule-jobs/{jobId}/copies        CopyList                              security_admin
 * GET  /api/v2/change/rule-jobs/{jobId}/copy?batch=&ruleUid=      CopyContent, audited     security_admin
 * </pre>
 *
 * Approval (contract section 5) refuses with 409 and one code: NOT_CHECKED, CHANGED_MEANWHILE (digest), NO_RULE_SELECTED,
 * COUNT_DOES_NOT_MATCH, ONE_MANAGER_PER_JOB, CREDENTIAL_NOT_FOUND, CANNOT_BE_COMPARED, REASON_REQUIRED,
 * BUSINESS_HOURS_CONFIRM_REQUIRED, START_AFTER_APPROVAL_ENDS, MANAGER_BUSY. A switch or permission that is off does not
 * refuse the approval; it is listed in {@code blockers} and refuses the run.
 *
 * <p>Blockers: RULE_CHANGE_LOCKED, VENDOR_SWITCH_OFF, TARGET_NOT_PERMITTED, NOT_A_MANAGEMENT_SERVER,
 * MANAGER_READS_PAUSED, MANAGER_CERTIFICATE_NOT_ACCEPTED and MANAGER_CERTIFICATE_CHANGED (one waits for acceptance),
 * NO_PERMITTED_ACCOUNT (no account named and none permitted) or CREDENTIAL_NOT_PERMITTED (the named one).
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
     * since the list is not evaluated. {@code leaveOutProtected} (only on a change): true takes the rules of protected
     * sites out of the job and leaves everything else as it is; the other fields are then not read.
     */
    public record JobRequest(String name, String action, List<String> lines, String candidateId, String listMadeAt,
            SettingsRequest settings, Boolean leaveOutProtected) {

        public JobRequest(String name, String action, List<String> lines, String candidateId, String listMadeAt,
                SettingsRequest settings) {
            this(name, action, lines, candidateId, listMadeAt, settings, null);
        }
    }

    /** {@code warningClass}: one of the words of {@link JobView#warnings()}; {@code ticked}: its rules join the job. */
    public record TickRequest(String warningClass, Boolean ticked) {
    }

    public record Settings(int firstBatch, int rulesPerCommit, String description, String afterBatch, int commitWaitMinutes,
            int stopAfterFailures, String startAt) {
    }

    /** {@code merge}: true for a job that merges rules and for its take back; left out of the answer for every other job. */
    public record JobSummary(String jobId, String name, String action, String state, int lineCount, int selectedRules,
            int partCount, String digest, String createdAt, String updatedAt, String checkedAt,
            @JsonInclude(JsonInclude.Include.NON_NULL) Boolean merge) {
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
     * NUMBER_NEEDS_POLICY, DUPLICATE_LINE, OUT_OF_SCOPE (then {@code reason}) or CANNOT_BE_COMPARED (never selected:
     * what the policy holds of the rule cannot be compared with the manager's answer). {@code selected}: the rule is part of the
     * job and of its digest. A null {@code lastHit} with a null {@code hits} means traffic is not known.
     */
    public record ItemView(int line, String text, String kind, String result, String reason, Integer duplicateOf,
            Integer partNo, String uid, String name, String layer, String rulebase, Integer position, Boolean enabled,
            String action, Cell source, Cell destination, Cell service, Long hits, String lastHit, String hitsCollectedAt,
            List<String> alsoInPolicies, String contentDigest, List<String> warnings, boolean selected,
            List<ProtectedSiteView> protectedSites) {
    }

    /**
     * Why a rule carries PROTECTED_SITE_NETWORK. {@code cell}: SOURCE or DESTINATION. {@code location} null: an extra
     * network of the settings. Empty for the replay viewer.
     */
    public record ProtectedSiteView(String cell, String object, String network, String location) {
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
     * {@code trafficNotKnown}: rules of the job without any stored hit counter. {@code write}: only for a job that writes
     * new rules, which holds no {@code items}; null otherwise. {@code takeBack}: only for the take back of such a job,
     * whose {@code action} reads {@code TAKE_BACK} here and in {@link JobSummary}; null otherwise.
     */
    public record JobView(String jobId, String name, String action, String state, String digest, String createdAt,
            String updatedAt, String checkedAt, String cancelledAt, String listMadeAt, String chosenCandidateId,
            Settings settings, List<String> tickedClasses, int lineCount, int selectedRules, Map<String, Integer> results,
            Map<String, Integer> warnings, boolean trafficSinceListEvaluated, int trafficNotKnown, List<PartView> parts,
            List<ItemView> items, List<CandidateView> candidates, Estimate estimate, WriteView write,
            TakeBackView takeBack) {
    }

    /** One entry of a cell of a new rule; {@code exists} is false for an object the run creates first. */
    public record WriteEntry(String name, boolean exists) {
    }

    /** {@code entries} is null when withheld (aiview); {@code count} always says how many there are. */
    public record WriteCell(int count, List<WriteEntry> entries) {
    }

    /**
     * One new rule of the order with its stored state; SKIPPED rules already stand on the manager. {@code managerWords}, here
     * and in the records below: what the manager said when it refused the item, withheld from aiview; null when the item is
     * not refused, the manager gave no text or the job's live lines are no longer kept.
     */
    public record WriteRule(String name, String comment, String action, WriteCell source, WriteCell destination,
            WriteCell service, String state, String note, String managerWords) {
    }

    /** {@code usedName}: the existing object the run used in place of creating this one, else null. */
    public record WriteObject(String name, String type, String value, String state, String note, String usedName,
            String managerWords) {
    }

    /** The comment of the narrowed rule; {@code changed} false: the label already stands there. */
    public record WriteLabel(String comment, boolean changed, String state, String note, String managerWords) {
    }

    public record WriteWarning(String code, String text) {
    }

    /**
     * The take back of a write job: the rules it removes, the comment it puts back ({@code comment} null: none is put
     * back) and the objects it leaves. {@code anchorName} is the narrowed rule; its number and layer are null when the
     * write job's plan cannot be read.
     */
    public record TakeBackView(String sourceJobId, String requestNumber, String layer, Integer anchorNumber,
            String anchorName, List<TakeBackRule> rules, TakeBackComment comment, List<WriteObject> objects,
            MergeView merge) {
    }

    /** One rule the write job created, with its state in the take back. */
    public record TakeBackRule(String name, String state, String note) {
    }

    /** {@code restored}: the old comment as it was before the write, empty when there was none, null when not known. */
    public record TakeBackComment(String restored, String state, String note) {
    }

    /**
     * The order of a job that writes new rules. Every new rule goes directly above the narrowed rule ({@code anchorNumber},
     * {@code anchorName}). {@code rehearsal}: discarded instead of published. {@code realRunAllowed}: a rehearsal of this
     * same order ended DONE and proves every fact it depends on; else {@code realRunBlockedBy} says which is open.
     * {@code rehearsalFacts}: on Palo Alto, each thing the rehearsal has to show and whether it did; else empty.
     */
    public record WriteView(boolean rehearsal, boolean realRunAllowed, List<String> realRunBlockedBy, String requestNumber, String layer,
            Integer anchorNumber, String anchorName, int changes, List<WriteRule> rules, List<WriteObject> objects,
            WriteLabel label, List<WriteWarning> warnings, List<RehearsalFact> rehearsalFacts,
            List<ValidationLine> validationLines, ValidationAnswer validationAnswer, MergeView merge) {
    }

    /**
     * The merge part of a write job that merges rules, or of its take back; null for every other job. The one entry of
     * {@code rules} is then the merged rule. {@code unionCell}: its one cell that holds the objects of all old rules:
     * source, destination or service. {@code rulesBetween}: enabled rules between the old ones when the job was made.
     */
    public record MergeView(String unionCell, int rulesBetween, List<MergeOldRule> oldRules) {
    }

    /**
     * An old rule of a merge, in policy order. {@code comment}: the whole comment the job writes with the disable, in a take
     * back the one it puts back; null when not known. The number and the cells are null when the plan cannot be read.
     */
    public record MergeOldRule(String uid, Integer number, String name, String comment, WriteCell source,
            WriteCell destination, WriteCell service, String state, String note, String managerWords) {
    }

    /** What a person answered to the job's validation warning; {@code goOn} false: stop and take the changes back. */
    public record ValidationAnswer(boolean goOn, String by, String reason, String at) {
    }

    /**
     * One line the manager's validation job answered. {@code kind}: DETAIL or WARNING. {@code about}: of a warning, what
     * of this job it names, in words without a name; else null. {@code text}: the manager's words, secrets removed;
     * withheld for the masked persona.
     */
    public record ValidationLine(String kind, String about, String text) {
    }

    /** One thing a Palo Alto rehearsal has to show: the request lines it proves, in words, and whether it is proven. */
    public record RehearsalFact(String lines, String words, boolean proven, String acceptedBy) {
    }

    /** {@code digest} and {@code ruleCount}: what the person saw and typed. {@code reason}: 5 to 500 characters. */
    public record ApproveRequest(String digest, Integer ruleCount, String credentialReferenceId,
            Boolean businessHoursConfirmed, String reason) {
    }

    /**
     * {@code reasonCode}: why a reason is needed, else null: NO_DISABLE_JOB, WITHIN_7_DAYS or NOT_PROVEN_ON_FIREWALL.
     * {@code installState}: of the source disable job, else null: INSTALLED or NOT_PROVEN. {@code freeFrom}: from when
     * no reason is needed (null while not proven). {@code blockers}: the words that would refuse the run now.
     * {@code warnings}: of a take back, what is known of the old rule; of a Panorama write job, the day number of new
     * rules it passes; never a refusal.
     */
    public record ApprovalPreview(String jobId, String state, String digest, int ruleCount, String managerId,
            boolean businessHoursConfirmRequired, boolean reasonRequired, String reasonCode, String installState,
            String freeFrom, int rulesWithoutDigest, List<String> blockers, List<String> requestLines,
            List<WriteWarning> warnings) {
    }

    public record ApprovalView(String approvedAt, String expiresAt, boolean used, boolean revoked) {
    }

    /** {@code decision}: CONTINUE, COMMIT_AGAIN, COMMIT_ALL (needs a reason), TAKE_BACK, COMPARE (read only, unclear
     * job) or SETTLE_UNCLEAR (needs {@code reason}). */
    public record DecisionRequest(String decision, String reason, Boolean businessHoursConfirmed) {
    }

    /**
     * {@code action}: DELETE or ENABLE after a finished disable job, CREATE after a finished delete job, REHEARSAL or
     * REAL_RUN for a checked write job, TAKE_BACK after a finished write job.
     */
    public record FollowUpRequest(String action, String name) {
    }

    public record BatchView(int batch, String target, String state, int rules) {
    }

    /**
     * {@code kind}: RULE, or OBJECT or LABEL for those items of a job that writes new rules; in a merge RULE is the merged
     * rule and OLD_RULE each rule it disables. {@code usedName}: the
     * existing object used in place of a new one, else null. {@code createdUid}: of a CREATE job only, the UID the manager
     * gave the rule it created again ({@code uid} stays the old, approved one); null when no accepted create answer holds
     * one, and for every other action. {@code managerWords}: see {@link WriteRule}.
     */
    public record RuleStateView(int batch, int line, String uid, String name, String state, String note, String kind,
            String usedName, String createdUid, String managerWords) {
    }

    /**
     * {@code reason}: the code word of the last state change. {@code ruleStates}: rules per state word.
     * {@code unansweredRequests}: ledger rows without an answer. {@code decisions}: what may be decided now;
     * SETTLE_UNCLEAR once a comparison has ended. {@code engineJobId}: the newest engine job, {@code runs}: all of them,
     * oldest first. {@code deleteDay}: only for a finished disable job with proven rules. {@code stateSince}: when the
     * job's state or code last changed, so since when a running job waits. {@code pendingRuleChanges}: only while a commit
     * of everything is asked for: the rules of the device group that were not committed before the job; null when unknown.
     */
    public record RunView(String jobId, String state, String reason, String engineJobId, ApprovalView approval,
            List<BatchView> batches, List<RuleStateView> rules, Map<String, Integer> ruleStates, int unansweredRequests,
            List<String> decisions, List<EngineRunView> runs, DeleteDayView deleteDay, boolean lockMayStand,
            String stateSince, Integer pendingRuleChanges, String answerUntil) {
    }

    /** {@code kind}: RUN or the decision word. {@code status}: ACTIVE, COMPLETED or ENDED (without completing). */
    public record EngineRunView(String engineJobId, String kind, String at, String status) {
    }

    /**
     * From when the proven rules may be deleted without a reason. {@code installState}: INSTALLED or NOT_PROVEN;
     * {@code freeFrom} is null while not proven.
     */
    public record DeleteDayView(String installState, String freeFrom) {
    }

    public record CopyView(int batch, String ruleUid, String name, String rulebase, String storedAt, String expiresAt) {
    }

    public record CopyList(List<CopyView> copies) {
    }

    /** The stored rule as the manager gave it. Real names: security_admin only, never the replay viewer. */
    public record CopyContent(int batch, String ruleUid, String name, String rulebase, String content, String oldText) {
        @Override
        public String toString() {
            return "CopyContent[batch=" + batch + "]";
        }
    }
}
