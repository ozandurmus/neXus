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
 */
public record ReportParameters(LocalDate from, LocalDate to, String framework, String policyId, String outcome,
        boolean includeBlocksAppendix, String assessmentId, String licenseScope) {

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
        String scope = null;
        if (template.licenseScopeParameter()) {
            scope = licenseScope == null || licenseScope.isBlank() ? DEFAULT_LICENSE_SCOPE : licenseScope.strip();
            if (!LICENSE_SCOPES.contains(scope)) {
                throw new Invalid("INVALID_PARAMETER", "Unknown license scope");
            }
        } else if (licenseScope != null) {
            throw new Invalid("INVALID_PARAMETER", "This report takes no license scope");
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
        return m;
    }
}
