package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixSummaryView;

/**
 * R1 report parameters (contract "UI": a date range; a framework for RPT-02). Dates are calendar days in the product
 * time zone (Europe/Istanbul); {@code to} is inclusive. Nothing here carries a name or an address.
 *
 * <p>ZM-01 (ZONE_MATRIX_CONTRACT.md 7.3) also takes an optional opaque {@code policyId} and {@code outcome} filter,
 * validated as the zone matrix summary route validates them, and the opt-in {@code includeBlocksAppendix} (default
 * {@code false}; ZM-38). Every other template refuses them (fail closed); an explicit {@code false} opt-in is the
 * default and is accepted.</p>
 *
 * <p>ACI-01 (pre-cutover impact assessment) takes exactly one {@code assessmentId}, the opaque UUID of a stored cutover
 * assessment, and no date range, framework or zone matrix parameter. Every other template refuses it.</p>
 *
 * <p>POL-01 (Policy Insights cleanup and change proposal, Part R lane R-6) takes either one {@code proposalId} (the opaque
 * UUID of a stored proposal) or one {@code policyId} with a {@code findingQueue} and an optional {@code unusedDays}
 * (1..36500); a request that names none gets the installation setting, which the caller passes in (PO D3 2026-12-09;
 * {@link #DEFAULT_UNUSED_DAYS} is only the last-resort fallback), and {@link #unusedDaysFromSetting} says so. No date range, framework or zone matrix parameter. Every other template refuses
 * the proposal id, the finding queue and the unused days (fail closed, like the ACI-01 assessment id).</p>
 *
 * <p>SRC-01 (source reach) takes {@code sourceAddresses}, one pasted list in any layout, and optionally the
 * {@code policyId} of the entry policy; no date range. The stored parameters keep only the entries that were read as
 * addresses.</p>
 */
public record ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
        boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
        Integer unusedDays, boolean unusedDaysFromSetting, String findingAction, String accessRunId, String labels,
        String labelWords, String sourceAddresses, String tufinRuns, String policyIds) {

    /** Every parameter but the policy list of the unused-rule workbook. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting, String findingAction, String accessRunId, String labels,
            String labelWords, String sourceAddresses, String tufinRuns) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, labelWords, sourceAddresses, tufinRuns, null);
    }

    /** The {@code parameters_json} key of POL-01's policy list. */
    public static final String POLICY_IDS = "policy_ids";
    /** Most policies one unused-rule workbook takes. */
    public static final int MAX_POLICY_IDS = 50;

    /**
     * POL-01 over several policies (PO 2026-12-25): the unused-rule workbook. It takes only the policy ids (at most
     * {@link #MAX_POLICY_IDS}; a repeated id counts once) and, if named, the {@code unused} queue: its groups are fixed, so it takes
     * no unused days, and no date range, proposal or single policy.
     */
    public static ReportParameters unusedRules(ReportTemplate template, List<String> ids, String findingQueue,
            boolean otherParameterGiven, Instant now) {
        if (!template.policyProposalParameters()) throw new Invalid("INVALID_PARAMETER", "This report takes no policy list");
        if (otherParameterGiven || findingQueue != null && !findingQueue.isBlank() && !"unused".equals(findingQueue.strip())) {
            throw new Invalid("INVALID_PARAMETER", "A policy list report takes only the policy ids (the unused-rule workbook)");
        }
        List<String> chosen = ids.stream().map(id -> id == null ? "" : id.strip()).distinct().toList();
        if (chosen.isEmpty()) throw new Invalid("POLICY_REPORT_TARGET_REQUIRED", "This report needs at least one policy id");
        if (chosen.size() > MAX_POLICY_IDS) {
            throw new Invalid("INVALID_PARAMETER", "This report takes at most " + MAX_POLICY_IDS + " policies");
        }
        if (chosen.stream().anyMatch(id -> id.isEmpty() || id.length() > 200 || id.indexOf(',') >= 0
                || id.chars().anyMatch(Character::isISOControl))) {
            throw new Invalid("INVALID_POLICY_ID", "Policy ids are opaque identifiers");
        }
        LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
        return new ReportParameters(today, today, null, null, null, false, null, null, null, null, null, false, null, null, null,
                null, null, null, String.join(",", chosen));
    }

    /** The chosen policies of the unused-rule workbook; empty for every other report. */
    public List<String> policyIdList() {
        return policyIds == null ? List.of() : List.of(policyIds.split(","));
    }

    /** Every parameter but the Tufin runs of SRC-01. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting, String findingAction, String accessRunId, String labels,
            String labelWords, String sourceAddresses) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, labelWords, sourceAddresses, null);
    }

    /** Every parameter but the pasted source addresses of SRC-01. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting, String findingAction, String accessRunId, String labels,
            String labelWords) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, labelWords, null);
    }

    /** Every parameter but the label filter. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting, String findingAction, String accessRunId) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, findingAction, accessRunId, null, null);
    }

    /** Every parameter but the access path run of ACC-01. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting, String findingAction) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, findingAction, null);
    }

    /** Every parameter but the Broad queue's rule action filter. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays, boolean unusedDaysFromSetting) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, unusedDaysFromSetting, null);
    }

    /** The POL-01 parameters with the unused days named by the request (or none). */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope, String proposalId, String findingQueue,
            Integer unusedDays) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, proposalId, findingQueue,
                unusedDays, false);
    }

    /** Every parameter but the POL-01 ones. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId, String licenseScope) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope, null, null, null);
    }

    /** The R1 parameters without any zone matrix parameter. */
    public ReportParameters(LocalDate from, LocalDate to, String framework) {
        this(from, to, framework, null, null, false, null, null);
    }

    /** The zone matrix parameters of ZM-01, without an assessment id. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, null, null);
    }

    /** The ACI-01 assessment id form, without a license scope. */
    public ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
            boolean includeBlocksAppendix, String assessmentId) {
        this(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, null);
    }

    /** Default range: the last seven days, today included. */
    public static final int DEFAULT_DAYS = 7;
    /** Longest range a report covers. */
    public static final int MAX_DAYS = 92;
    public static final String ALL_FRAMEWORKS = "ALL";
    /** The framework keys, primary first (PO decision 2026-11-05: CIS and NIST headline). */
    public static final List<String> FRAMEWORKS = List.of("CIS", "NIST_800_53", "PCI_DSS", "FINANCIAL_BASELINE");
    /** The {@code parameters_json} key of the ZM-01 blocks appendix opt-in; present (as "true") only when opted in. */
    public static final String INCLUDE_BLOCKS_APPENDIX = "include_blocks_appendix";
    /** The {@code parameters_json} key of the ACI-01 assessment id. */
    public static final String ASSESSMENT_ID = "assessment_id";
    /** The {@code parameters_json} key of the LIC-01 license scope. */
    public static final String LICENSE_SCOPE = "license_scope";
    /** The closed LIC-01 license scopes; {@link #DEFAULT_LICENSE_SCOPE} when omitted. */
    public static final List<String> LICENSE_SCOPES = List.of("EXPIRED", "EXPIRING_30", "EXPIRING_90", "ALL");
    public static final String DEFAULT_LICENSE_SCOPE = "EXPIRED";
    /** The {@code parameters_json} key of the ACC-01 access path run id. */
    public static final String ACCESS_RUN_ID = "access_run_id";
    /** The {@code parameters_json} key of SRC-01's source addresses. */
    public static final String SOURCE_ADDRESSES = "source_addresses";
    /** Longest pasted source list, in characters. */
    public static final int MAX_SOURCE_TEXT = 4000;
    /** The {@code parameters_json} keys of POL-01. */
    public static final String PROPOSAL_ID = "proposal_id";
    public static final String POLICY_ID = "policy_id";
    public static final String FINDING_QUEUE = "finding_queue";
    public static final String UNUSED_DAYS = "unused_days";
    public static final String FINDING_ACTION = "finding_action";
    /** The {@code parameters_json} keys of the label filter: the chosen labels in words, and their ids. */
    public static final String LABELS = "labels";
    public static final String LABEL_IDS = "label_ids";
    /** The closed rule action filter of the {@code broad} queue; absent means every action. */
    public static final List<String> FINDING_ACTIONS = List.of("ALLOW", "DENY", "OTHER");
    /** The closed POL-01 finding queues: the six Insights Action Queues and every insight of the policy. */
    public static final List<String> FINDING_QUEUES = List.of("expired", "disabled", "shadowed", "unused", "broad", "reorder", "objects", "all");
    /**
     * The last-resort Unused queue threshold (PO Q-R1, 2026-12-07: 180 days). The installation setting is the default
     * (PO D3, 2026-12-09); this number is used only where no setting can be read.
     */
    public static final int DEFAULT_UNUSED_DAYS = 180;
    public static final int MAX_UNUSED_DAYS = 36500;
    private static final java.util.regex.Pattern UUID_SHAPE = java.util.regex.Pattern
            .compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    public static final class Invalid extends RuntimeException {
        private final String code;

        public Invalid(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /** Parses and validates; blank values take their defaults. */
    public static ReportParameters parse(ReportTemplate template, String from, String to, String framework, Instant now) {
        return parse(template, from, to, framework, null, null, null, now);
    }

    /**
     * Parses and validates, with the zone matrix parameters of ZM-01 ({@code null}: not given). A blank
     * {@code policyId} or an outcome outside the summary route's list is refused; a zone matrix parameter on any other
     * template is refused with {@code INVALID_PARAMETER}.
     */
    public static ReportParameters parse(ReportTemplate template, String from, String to, String framework,
            String policyId, String outcome, Boolean includeBlocksAppendix, Instant now) {
        return parse(template, from, to, framework, policyId, outcome, includeBlocksAppendix, null, now);
    }

    /**
     * As above, with the ACI-01 assessment id ({@code null}: not given). ACI-01 needs a well-formed id and refuses a date
     * range, a framework and any zone matrix parameter; every other template refuses an assessment id. Whether the id
     * names a stored assessment is decided by the report service, which refuses an unknown one with
     * {@code ASSESSMENT_NOT_FOUND}.
     */
    public static ReportParameters parse(ReportTemplate template, String from, String to, String framework,
            String policyId, String outcome, Boolean includeBlocksAppendix, String assessmentId, Instant now) {
        return parse(template, from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, null, now);
    }

    /**
     * As above, with the LIC-01 {@code licenseScope} ({@code null} or blank: {@code EXPIRED} on LIC-01). Only LIC-01
     * accepts it; any other template, and any value outside {@link #LICENSE_SCOPES}, is refused with
     * {@code INVALID_PARAMETER}.
     */
    public static ReportParameters parse(ReportTemplate template, String from, String to, String framework,
            String policyId, String outcome, Boolean includeBlocksAppendix, String assessmentId, String licenseScope,
            Instant now) {
        return parse(template, from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                null, null, null, DEFAULT_UNUSED_DAYS, now);
    }

    /**
     * As above, with the POL-01 parameters: one {@code proposalId}, or {@code policyId} with a {@code findingQueue} and an
     * optional {@code unusedDays} ({@code null}: {@code installationUnusedDays}, the installation setting the caller read). Only
     * POL-01 accepts them; any other template refuses each of them with {@code INVALID_PARAMETER}. Whether the proposal or the policy is stored is decided by the report service
     * ({@code PROPOSAL_NOT_FOUND}, {@code POLICY_NOT_FOUND}).
     */
    public static ReportParameters parse(ReportTemplate template, String from, String to, String framework,
            String policyId, String outcome, Boolean includeBlocksAppendix, String assessmentId, String licenseScope,
            String proposalId, String findingQueue, Integer unusedDays, int installationUnusedDays, Instant now) {
        if (!template.policyProposalParameters() && (proposalId != null || findingQueue != null || unusedDays != null)) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no proposal id, finding queue or unused days");
        }
        String scope = null;
        if (template.licenseScopeParameter()) {
            scope = licenseScope == null || licenseScope.isBlank() ? DEFAULT_LICENSE_SCOPE : licenseScope.strip();
            if (!LICENSE_SCOPES.contains(scope)) {
                throw new Invalid("INVALID_PARAMETER", "Unknown license scope");
            }
        } else if (licenseScope != null) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no license scope");
        }
        if (template.accessRunParameter()) {
            if (from != null && !from.isBlank() || to != null && !to.isBlank()) {
                throw new Invalid("INVALID_PARAMETER", "This report takes no date range, only one access path run id");
            }
            if (framework != null && !framework.isBlank()) throw new Invalid("INVALID_FRAMEWORK", "This report takes no framework");
            if (policyId != null || outcome != null || Boolean.TRUE.equals(includeBlocksAppendix) || assessmentId != null) {
                throw new Invalid("INVALID_PARAMETER", "This report takes no zone matrix or assessment parameter");
            }
            LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
            return new ReportParameters(today, today, null);
        }
        if (template.assessmentParameter()) {
            if (from != null && !from.isBlank() || to != null && !to.isBlank()) {
                throw new Invalid("INVALID_PARAMETER", "This report takes no date range, only one assessment id");
            }
            if (framework != null && !framework.isBlank()) throw new Invalid("INVALID_FRAMEWORK", "This report takes no framework");
            if (policyId != null || outcome != null || Boolean.TRUE.equals(includeBlocksAppendix)) {
                throw new Invalid("INVALID_PARAMETER", "This report takes no zone matrix parameter");
            }
            String id = assessmentId == null ? "" : assessmentId.strip();
            if (id.isEmpty()) throw new Invalid("ASSESSMENT_ID_REQUIRED", "This report needs the id of one stored assessment");
            if (!UUID_SHAPE.matcher(id).matches()) throw new Invalid("INVALID_ASSESSMENT_ID", "Assessment ids are opaque UUIDs");
            LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
            return new ReportParameters(today, today, null, null, null, false, id);
        }
        if (template.policyProposalParameters()) {
            return policyProposal(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, proposalId,
                    findingQueue, unusedDays, installationUnusedDays, now);
        }
        if (template.sourceReachParameters()) {
            return sourceReach(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, now);
        }
        if (assessmentId != null) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no assessment id");
        }
        LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
        LocalDate end = date(to).orElse(today);
        LocalDate start = date(from).orElse(end.minusDays(DEFAULT_DAYS - 1L));
        if (end.isAfter(today)) throw new Invalid("INVALID_DATE_RANGE", "The range may not end after today");
        if (start.isAfter(end)) throw new Invalid("INVALID_DATE_RANGE", "The range starts after it ends");
        if (ChronoUnit.DAYS.between(start, end) + 1 > MAX_DAYS) {
            throw new Invalid("INVALID_DATE_RANGE", "A report covers at most " + MAX_DAYS + " days");
        }
        String fw = null;
        if (template.frameworkParameter()) {
            fw = framework == null || framework.isBlank() ? ALL_FRAMEWORKS : framework.strip();
            if (!ALL_FRAMEWORKS.equals(fw) && !FRAMEWORKS.contains(fw)) {
                throw new Invalid("INVALID_FRAMEWORK", "Unknown framework");
            }
        } else if (framework != null && !framework.isBlank()) {
            throw new Invalid("INVALID_FRAMEWORK", "This report takes no framework");
        }
        boolean appendix = Boolean.TRUE.equals(includeBlocksAppendix);
        if (!template.zoneMatrixParameters()) {
            if (policyId != null || outcome != null || appendix) {
                throw new Invalid("INVALID_PARAMETER", "This report takes no zone matrix parameter");
            }
            return new ReportParameters(start, end, fw, null, null, false, null, scope);
        }
        ZoneMatrixSummaryView.Query query;
        try {
            query = ZoneMatrixSummaryView.Query.parse(policyId, outcome, null);
        } catch (ZoneMatrixService.Refused e) {
            throw new Invalid(e.code, e.getMessage());
        }
        return new ReportParameters(start, end, fw, query.policyId(), query.outcome(), appendix);
    }

    /** {@code this} with the Broad queue's rule action filter; blank means every action, anywhere else it is refused. */
    public ReportParameters withFindingAction(String action) {
        String value = action == null ? "" : action.strip();
        if (value.isEmpty()) return this;
        if (!"broad".equals(findingQueue)) throw new Invalid("INVALID_PARAMETER", "Only the Broad queue report takes a rule action");
        if (!FINDING_ACTIONS.contains(value)) throw new Invalid("INVALID_FINDING_ACTION", "Unknown rule action filter");
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, value);
    }

    /**
     * {@code this} with the label filter's values (label ids and {@code none.<groupId>}, comma separated; blank: no filter).
     * Refused on a report that offers none. Whether each value names a label in use is decided by the report service.
     */
    public ReportParameters withLabels(ReportTemplate template, String raw) {
        String value = raw == null ? "" : java.util.Arrays.stream(raw.split(",")).map(String::strip).filter(v -> !v.isEmpty())
                .distinct().collect(java.util.stream.Collectors.joining(","));
        if (value.isEmpty()) return this;
        if (template.labelTargets() == ReportTemplate.LabelTargets.NONE) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no label filter");
        }
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, findingAction, accessRunId, value, null);
    }

    /** {@code this} with the chosen filter in words, as the report header names it. */
    ReportParameters withLabelWords(String words) {
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, words);
    }

    /** {@link #asMap()} as a rendered header prints it: the labels by name, without their ids. */
    public Map<String, String> headerMap() {
        Map<String, String> m = asMap();
        m.remove(LABEL_IDS);
        // The workbook names every policy; the header says only how many were asked for.
        if (m.remove(POLICY_IDS) != null) m.put("policies_asked", Integer.toString(policyIdList().size()));
        return m;
    }

    /** {@code this} with ACC-01's access path run id; required there, refused on every other template. */
    public ReportParameters withAccessRun(ReportTemplate template, String runId) {
        String value = runId == null ? "" : runId.strip();
        if (!template.accessRunParameter()) {
            if (runId != null) throw new Invalid("INVALID_PARAMETER", "This report takes no access path run id");
            return this;
        }
        if (value.isEmpty()) throw new Invalid("ACCESS_RUN_ID_REQUIRED", "This report needs the id of one access path run");
        if (!UUID_SHAPE.matcher(value).matches()) throw new Invalid("INVALID_ACCESS_RUN_ID", "Run ids are opaque UUIDs");
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, findingAction, value);
    }

    /** POL-01: one stored proposal, or one policy with one finding queue; never a date range, framework or zone matrix parameter. */
    private static ReportParameters policyProposal(String from, String to, String framework, String policyId, String outcome,
            Boolean includeBlocksAppendix, String assessmentId, String proposalId, String findingQueue, Integer unusedDays,
            int installationUnusedDays, Instant now) {
        if (from != null && !from.isBlank() || to != null && !to.isBlank()) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no date range, only one proposal or one policy queue");
        }
        if (framework != null && !framework.isBlank()) throw new Invalid("INVALID_FRAMEWORK", "This report takes no framework");
        if (outcome != null || Boolean.TRUE.equals(includeBlocksAppendix) || assessmentId != null) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no zone matrix or assessment parameter");
        }
        LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
        String proposal = proposalId == null ? "" : proposalId.strip();
        String policy = policyId == null ? "" : policyId.strip();
        if (!proposal.isEmpty()) {
            if (!policy.isEmpty() || findingQueue != null || unusedDays != null) {
                throw new Invalid("INVALID_PARAMETER", "A proposal report takes no policy id, finding queue or unused days");
            }
            if (!UUID_SHAPE.matcher(proposal).matches()) throw new Invalid("INVALID_PROPOSAL_ID", "Proposal ids are opaque UUIDs");
            return new ReportParameters(today, today, null, null, null, false, null, null, proposal, null, null);
        }
        if (proposalId != null) throw new Invalid("INVALID_PROPOSAL_ID", "Proposal ids are opaque UUIDs");
        if (policy.isEmpty()) {
            throw new Invalid("POLICY_REPORT_TARGET_REQUIRED", "This report needs one proposal id, or a policy id with a finding queue");
        }
        if (policy.length() > 200 || policy.chars().anyMatch(Character::isISOControl)) {
            throw new Invalid("INVALID_POLICY_ID", "Policy ids are opaque identifiers");
        }
        String queue = findingQueue == null ? "" : findingQueue.strip();
        if (!FINDING_QUEUES.contains(queue)) throw new Invalid("INVALID_FINDING_QUEUE", "Unknown finding queue");
        boolean fromSetting = unusedDays == null;
        int days = fromSetting ? (installationUnusedDays < 1 || installationUnusedDays > MAX_UNUSED_DAYS
                ? DEFAULT_UNUSED_DAYS : installationUnusedDays) : unusedDays;
        if (days < 1 || days > MAX_UNUSED_DAYS) throw new Invalid("INVALID_UNUSED_DAYS", "Unused days are 1 to " + MAX_UNUSED_DAYS);
        return new ReportParameters(today, today, null, policy, null, false, null, null, null, queue, days, fromSetting);
    }

    /** SRC-01: the entry policy is optional; the addresses are added by {@link #withSourceReach}. */
    private static ReportParameters sourceReach(String from, String to, String framework, String policyId, String outcome,
            Boolean includeBlocksAppendix, String assessmentId, Instant now) {
        if (from != null && !from.isBlank() || to != null && !to.isBlank()) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no date range, only source addresses");
        }
        if (framework != null && !framework.isBlank()) throw new Invalid("INVALID_FRAMEWORK", "This report takes no framework");
        if (outcome != null || Boolean.TRUE.equals(includeBlocksAppendix) || assessmentId != null) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no zone matrix or assessment parameter");
        }
        String policy = policyId == null ? "" : policyId.strip();
        if (policy.length() > 200 || policy.chars().anyMatch(Character::isISOControl)) {
            throw new Invalid("INVALID_POLICY_ID", "Policy ids are opaque identifiers");
        }
        LocalDate today = now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
        return new ReportParameters(today, today, null, policy.isEmpty() ? null : policy, null, false);
    }

    /** {@code this} with SRC-01's pasted source addresses; required there, refused on every other template. */
    public ReportParameters withSourceReach(ReportTemplate template, String pasted) {
        if (!template.sourceReachParameters()) {
            if (pasted != null) throw new Invalid("INVALID_PARAMETER", "This report takes no source addresses");
            return this;
        }
        String value = pasted == null ? "" : pasted.strip();
        if (value.chars().allMatch(c -> Character.isWhitespace(c) || c == ',' || c == ';')) {
            throw new Invalid("SOURCE_ADDRESSES_REQUIRED", "Paste at least one source address");
        }
        if (value.length() > MAX_SOURCE_TEXT) {
            throw new Invalid("INVALID_SOURCE_ADDRESSES", "The pasted list is longer than " + MAX_SOURCE_TEXT + " characters");
        }
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, labelWords,
                value);
    }

    /**
     * {@code this} with the access path runs that asked Tufin for SRC-01 (comma separated ids); refused on every other
     * template. It is the last step: the other {@code with} methods drop it.
     */
    public ReportParameters withTufinRuns(ReportTemplate template, String ids) {
        if (ids == null || ids.isBlank()) return this;
        if (!template.sourceReachParameters()) throw new Invalid("INVALID_PARAMETER", "This report takes no Tufin runs");
        List<String> runs = SourceReachFirewalls.runIds(ids);
        if (runs == null) throw new Invalid("INVALID_PARAMETER", "Tufin runs are at most " + SourceReachFirewalls.MAX_RUNS
                + " run ids");
        return new ReportParameters(from, to, framework, policyId, outcome, includeBlocksAppendix, assessmentId, licenseScope,
                proposalId, findingQueue, unusedDays, unusedDaysFromSetting, findingAction, accessRunId, labels, labelWords,
                sourceAddresses, String.join(",", runs));
    }

    public List<String> tufinRunIds() {
        return tufinRuns == null ? List.of() : List.of(tufinRuns.split(","));
    }

    /** True when this POL-01 run names one stored proposal (otherwise one policy queue). */
    public boolean proposalMode() {
        return proposalId != null;
    }

    private static Optional<LocalDate> date(String value) {
        if (value == null || value.isBlank()) return Optional.empty();
        try {
            return Optional.of(LocalDate.parse(value.strip()));
        } catch (DateTimeParseException e) {
            throw new Invalid("INVALID_DATE_RANGE", "Dates are yyyy-MM-dd");
        }
    }

    /** Window start (inclusive), the start of {@code from} in the product time zone. */
    public Instant windowStart() {
        return from.atStartOfDay(JobWindowPolicy.ZONE_ID).toInstant();
    }

    /** Window end (exclusive), the start of the day after {@code to}. */
    public Instant windowEnd() {
        return to.plusDays(1).atStartOfDay(JobWindowPolicy.ZONE_ID).toInstant();
    }

    /** Stable key order for {@code parameters_json} and every rendered header. */
    public Map<String, String> asMap() {
        Map<String, String> m = new LinkedHashMap<>();
        // ACC-01 is one stored access path run as it is: no date range is part of its run.
        if (accessRunId != null) {
            m.put(ACCESS_RUN_ID, accessRunId);
            return m;
        }
        // POL-01 over several policies: the unused-rule workbook.
        if (policyIds != null) {
            m.put(POLICY_IDS, policyIds);
            m.put(FINDING_QUEUE, "unused");
            return m;
        }
        // POL-01 is one stored proposal, or one policy queue as stored now: no date range is part of its run.
        if (proposalId != null) {
            m.put(PROPOSAL_ID, proposalId);
            return m;
        }
        if (findingQueue != null) {
            m.put(POLICY_ID, policyId);
            m.put(FINDING_QUEUE, findingQueue);
            m.put(UNUSED_DAYS, Integer.toString(unusedDays == null ? DEFAULT_UNUSED_DAYS : unusedDays));
            if (findingAction != null) m.put(FINDING_ACTION, findingAction);
            return m;
        }
        // SRC-01 reads what is stored now. Only the entries read as addresses are kept; other pasted text is not.
        if (sourceAddresses != null) {
            SourceReachReportBuilder.Pasted pasted = SourceReachReportBuilder.parse(sourceAddresses);
            m.put(SOURCE_ADDRESSES, String.join(", ", pasted.sources()));
            int notRun = pasted.unreadable().size() + pasted.beyondLimit().size();
            if (notRun > 0) m.put("entries_not_run", Integer.toString(notRun));
            if (policyId != null) m.put(POLICY_ID, policyId);
            if (tufinRuns != null) m.put("tufin_runs", tufinRuns);
            return m;
        }
        // ACI-01 is the stored assessment as it is: no date range is part of its run.
        if (assessmentId != null) {
            m.put(ASSESSMENT_ID, assessmentId);
            return m;
        }
        m.put("from", from.toString());
        m.put("to", to.toString());
        if (framework != null) m.put("framework", framework);
        if (policyId != null) m.put("policy_id", policyId);
        if (outcome != null) m.put("outcome", outcome);
        if (includeBlocksAppendix) m.put(INCLUDE_BLOCKS_APPENDIX, "true");
        if (licenseScope != null) m.put(LICENSE_SCOPE, licenseScope);
        if (labels != null) {
            m.put(LABELS, labelWords == null ? labels : labelWords);
            m.put(LABEL_IDS, labels);
        }
        return m;
    }
}
