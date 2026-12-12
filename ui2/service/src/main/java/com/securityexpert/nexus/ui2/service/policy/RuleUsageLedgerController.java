package com.securityexpert.nexus.ui2.service.policy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

import org.apache.tomcat.util.http.fileupload.FileUpload;
import org.apache.tomcat.util.http.fileupload.UploadContext;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.policy.LedgerUploadLimits;
import com.securityexpert.nexus.ui2.service.policy.OfflineCsv;
import com.securityexpert.nexus.ui2.service.policy.PolicyBulkhead;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerAdmin;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The rule object usage ledger's day intake, summary and gateway alias table (RULE_OBJECT_USAGE_LEDGER_AMENDMENT section 6 and 13; step L5).
 * One day of an S1 export goes in through {@code POST .../rule-usage-ledger/uploads}; the answer is the outcome word and counts, never a row,
 * a gateway value or a digest. The file is streamed and parsed in memory and never stored (ROU-L1). Writes need the role that may upload an
 * offline analysis (security_admin or onboarding_admin) and are refused to a masked (aiview) viewer; confirming a gateway alias needs
 * security_admin. One uploaded day can be deleted again ({@code POST .../uploads/remove}, the same role as the upload). The summary read is counts, dates and closed words, and a masked viewer never sees an alias value.
 */
@RestController
public final class RuleUsageLedgerController {
    private static final String BASE = "/api/v2/policy/policies/{id}/rule-usage-ledger";
    private final PolicyQueryService policies;
    private final RouLedgerDayIntake intake;
    private final RouLedgerAdmin admin;
    private final RbacEvaluator rbac;
    private final PolicyBulkhead heavy;
    private final ObjectMapper json = new ObjectMapper();
    private final Semaphore uploads = new Semaphore(1);
    /** The stored upload limits, read at the start of each request; without it the defaults apply. */
    private volatile Supplier<LedgerUploadLimits.Current> limits = LedgerUploadLimits::defaults;

    @org.springframework.beans.factory.annotation.Autowired
    public RuleUsageLedgerController(PolicyQueryService policies, RouLedgerDayIntake intake, RouLedgerAdmin admin, RbacEvaluator rbac,
            PolicyBulkhead heavy) {
        this.policies = policies; this.intake = intake; this.admin = admin; this.rbac = rbac; this.heavy = heavy;
    }

    /** The stored upload limits (a security_admin setting, {@link RouLedgerSettingsService}); the summary and each upload read them once. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setSettings(RouLedgerSettingsService settings) {
        this.limits = settings;
    }

    @GetMapping(BASE)
    public ResponseEntity<?> summary(@PathVariable String id, HttpServletRequest request) {
        var stored = policies.find(id);
        if (stored.isEmpty()) return error(404, "POLICY_NOT_FOUND");
        var body = new LinkedHashMap<>(admin.summary(id));
        // The rules the ledger saw removed (7.4): an additive block; a read that fails is {unreadable: true} and the rest of the summary still answers.
        var metadata = stored.get().metadata();
        body.put("removedRules", admin.removedRules(id, metadata == null ? null : metadata.vendor()));
        body.put("canManage", canManage(request));
        body.put("canConfirmAliases", canConfirm(request));
        body.put("aliasCount", admin.aliasCount(id));
        var limits = this.limits.get();
        body.put("limits", Map.of("maxRows", limits.maxRows(), "maxBytes", limits.maxBytes(), "maxCompressedBytes", limits.maxCompressedBytes(),
            // The two limits of one file that are constants (ROU-L14): shown next to the settable ones, never settable.
            "maxAggregates", RouLedgerDayIntake.MAX_AGGREGATES, "maxGatewayValues", RouLedgerDayIntake.MAX_GATEWAY_VALUES, "source", limits.source().name()));
        return ok(body);
    }

    @GetMapping(BASE + "/gateway-aliases")
    public ResponseEntity<?> aliases(@PathVariable String id, HttpServletRequest request) {
        if (policies.find(id).isEmpty()) return error(404, "POLICY_NOT_FOUND");
        // The alias values are device identities: a masked (aiview) viewer gets the count only.
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return ok(Map.of("aliasCount", admin.aliasCount(id), "aliases", List.of(), "canConfirmAliases", false));
        var list = new ArrayList<Map<String, Object>>();
        for (var alias : admin.aliases(id)) {
            var entry = new LinkedHashMap<String, Object>();
            entry.put("aliasId", alias.aliasId()); entry.put("logValue", alias.logValue()); entry.put("deviceId", alias.deviceId());
            entry.put("confirmedAt", alias.confirmedAt() == null ? "" : alias.confirmedAt().toString());
            list.add(entry);
        }
        return ok(Map.of("aliasCount", list.size(), "aliases", list, "canConfirmAliases", canConfirm(request)));
    }

    @PostMapping(path = BASE + "/gateway-aliases", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> confirmAlias(@PathVariable String id, @RequestBody Map<String, String> body, HttpServletRequest request) {
        if (!canConfirm(request)) return error(403, "SECURITY_ADMIN_REQUIRED");
        if (policies.find(id).isEmpty()) return error(404, "POLICY_NOT_FOUND");
        try {
            var confirmation = admin.confirmAlias(actor(request), id, body.get("logValue"), body.get("deviceId"));
            if (!confirmation.created()) return error(409, "ALIAS_EXISTS");
            return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(new PolicyResponse(Map.of("aliasId", confirmation.aliasId())));
        } catch (IllegalArgumentException invalid) {
            return error(400, invalid.getMessage() != null && invalid.getMessage().startsWith("ALIAS_") ? invalid.getMessage() : "ALIAS_INVALID");
        }
    }

    /** A POST rather than a DELETE: a route carries one wildcard (the policy), and the alias id travels in the body. */
    @PostMapping(path = BASE + "/gateway-aliases/remove", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> removeAlias(@PathVariable String id, @RequestBody Map<String, String> body, HttpServletRequest request) {
        if (!canConfirm(request)) return error(403, "SECURITY_ADMIN_REQUIRED");
        String aliasId = body.get("aliasId");
        if (aliasId == null || aliasId.isEmpty()) return error(400, "ALIAS_ID_REQUIRED");
        return admin.removeAlias(actor(request), id, aliasId) ? ok(Map.of("deleted", true)) : error(404, "ALIAS_NOT_FOUND");
    }

    /**
     * Deletes one uploaded day (amendment 6.3: resolves a DAY_OVERLAP; a sealed day is refused). A POST rather than a DELETE: the route gate
     * resolves one wildcarded segment per route (the policy), so the upload id travels in the body like the alias id above. The answer is
     * {@code {deleted:true}}, 404 POLICY_NOT_FOUND or UPLOAD_NOT_FOUND, 409 DAY_SEALED; a masked (aiview) viewer is refused.
     */
    @PostMapping(path = BASE + "/uploads/remove", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> deleteUpload(@PathVariable String id, @RequestBody Map<String, String> body, HttpServletRequest request) {
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        if (policies.find(id).isEmpty()) return error(404, "POLICY_NOT_FOUND");
        String uploadId = body.get("uploadId");
        if (uploadId == null || uploadId.isEmpty() || uploadId.length() > 64) return error(400, "UPLOAD_ID_REQUIRED");
        var deletion = admin.deleteUpload(actor(request), id, uploadId);
        return switch (deletion.outcome()) {
            case DELETED -> ok(Map.of("deleted", true, "coverageRecomputed", deletion.coverageRecomputed()));
            case DAY_SEALED -> error(409, "DAY_SEALED");
            case NOT_FOUND -> error(404, "UPLOAD_NOT_FOUND");
        };
    }

    /**
     * Deletes the observed value sets of this policy on demand (PO Q6, delete on demand; amendment section 11). Daily counts, coverage, rule
     * history and uploads stay. A POST for the same one-wildcard reason as above; same guard and same action as {@code uploads/remove}. The
     * answer is {@code {deleted:true, valueSetsDeleted:n}}; n = 0 is a normal answer (nothing was held).
     */
    @PostMapping(path = BASE + "/value-sets/remove")
    public ResponseEntity<?> deleteValueSets(@PathVariable String id, HttpServletRequest request) {
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        if (policies.find(id).isEmpty()) return error(404, "POLICY_NOT_FOUND");
        long deleted = admin.deleteValueSets(actor(request), id);
        return ok(Map.of("deleted", true, "valueSetsDeleted", deleted));
    }

    @PostMapping(path = BASE + "/uploads", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> upload(@PathVariable String id, HttpServletRequest request) {
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        if (!uploads.tryAcquire()) return error(429, "LEDGER_BUSY: retry after the current upload completes");
        var permit = heavy.tryEnter();
        if (permit == null) { uploads.release(); return PolicyBulkhead.busy(); }
        try {
            if (policies.find(id).isEmpty()) return error(404, "POLICY_NOT_FOUND");
            // The limits are read once here: an upload in flight keeps the limits it started with (the intake reads the same cached setting).
            final var limits = this.limits.get();
            var upload = new FileUpload(); upload.setSizeMax(limits.maxBytes() + 65536); upload.setFileSizeMax(limits.maxBytes());
            upload.setFileCountMax(2); upload.setHeaderEncoding("UTF-8");
            var parts = upload.getItemIterator(new UploadContext() {
                public String getCharacterEncoding() { return "UTF-8"; }
                public String getContentType() { return request.getContentType(); }
                public long contentLength() { return request.getContentLengthLong(); }
                public InputStream getInputStream() throws IOException { return request.getInputStream(); }
            });
            if (!parts.hasNext()) return error(400, "MULTIPART_MAPPING_FIRST: send mapping, then file");
            var mappingPart = parts.next();
            if (!mappingPart.isFormField() || !mappingPart.getFieldName().equals("mapping")) return error(400, "MULTIPART_MAPPING_FIRST: send mapping, then file");
            byte[] mappingBytes;
            try (var stream = mappingPart.openStream()) { mappingBytes = stream.readNBytes(16385); }
            if (mappingBytes.length > 16384) return error(400, "CSV_MAPPING: mapping is too large");
            Map<String, String> mapping;
            try { mapping = json.readValue(new String(mappingBytes, StandardCharsets.UTF_8), new TypeReference<Map<String, String>>() {}); }
            catch (IOException invalid) { return error(400, "CSV_MAPPING: mapping must be a JSON object of field/header names"); }
            if (!parts.hasNext()) return error(400, "CSV_FILE_REQUIRED");
            var file = parts.next();
            if (file.isFormField() || !file.getFieldName().equals("file")) return error(400, "CSV_FILE_REQUIRED");
            String filename = file.getName();
            if (filename == null) return error(400, "CSV_FILE_REQUIRED");
            filename = filename.replace('\\', '/'); filename = filename.substring(filename.lastIndexOf('/') + 1);
            String lowerName = filename.toLowerCase(Locale.ROOT); boolean gzip = lowerName.endsWith(".csv.gz");
            if (filename.isBlank() || filename.length() > 200 || filename.chars().anyMatch(Character::isISOControl)
                    || !(gzip || lowerName.endsWith(".csv"))) return error(400, "CSV_FILENAME: upload a .csv or .csv.gz file with a name of at most 200 characters");
            RouLedgerDayIntake.Result result;
            // A .csv.gz body is inflated while it streams; the decompressed limit is enforced by the intake, the compressed one here.
            try (var stream = file.openStream(); var csv = gzip ? OfflineCsv.gzip(compressedLimit(stream, limits.maxCompressedBytes())) : stream) {
                result = intake.ingest(actor(request), id, csv, mapping);
            }
            if (parts.hasNext()) return error(400, "MULTIPART_PARTS: exactly mapping and one file are allowed");
            return answer(result);
        } catch (IOException invalid) {
            // Multipart exceptions may contain filenames or raw data: never echo or log them.
            if (sizeExceeded(invalid)) {
                // The multipart reader stopped the file at the byte limit this upload started with: the same BYTES word and value the intake gives.
                var body = new LinkedHashMap<String, Object>();
                body.put("error", "LIMIT_EXCEEDED: the upload is larger than the ledger limit: " + RouLedgerDayIntake.SPLIT_ADVICE);
                body.put("limit", RouLedgerDayIntake.Limit.BYTES.name()); body.put("limitValue", this.limits.get().maxBytes());
                return ResponseEntity.status(413).cacheControl(CacheControl.noStore()).body(body);
            }
            return error(400, "CSV_UPLOAD_INVALID: UTF-8 CSV only, valid multipart required");
        } finally { permit.close(); uploads.release(); }
    }

    private static boolean sizeExceeded(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            String name = cause.getClass().getSimpleName();
            if (name.contains("SizeLimitExceeded") || name.contains("FileSizeLimitExceeded")) return true;
        }
        return false;
    }

    /** Bounds the compressed bytes of a .csv.gz upload by the compressed limit the upload started with (a quarter of the decompressed limit). */
    private static InputStream compressedLimit(InputStream raw, long limit) {
        return new java.io.FilterInputStream(raw) {
            private long bytes;
            private void count(long n) {
                if (n > 0 && (bytes += n) > limit) throw new IllegalArgumentException("LIMIT_EXCEEDED: compressed size");
            }
            @Override public int read() throws IOException { int b = in.read(); if (b >= 0) count(1); return b; }
            @Override public int read(byte[] b, int off, int len) throws IOException { int n = in.read(b, off, len); count(n); return n; }
        };
    }

    /** The outcome word and counts only. */
    private static ResponseEntity<?> answer(RouLedgerDayIntake.Result result) {
        var body = new LinkedHashMap<String, Object>();
        body.put("outcome", result.outcome().name());
        if (result.uploadId() != null) body.put("uploadId", result.uploadId());
        if (result.day() != null) body.put("day", result.day().toString());
        body.put("rows", result.rows()); body.put("attributedRows", result.attributedRows());
        body.put("unattributableRows", result.unattributableRows()); body.put("notInSnapshotRows", result.notInSnapshotRows());
        body.put("dayMismatchRows", result.dayMismatchRows()); body.put("invalidByReason", result.invalidByReason());
        body.put("coveredGateways", result.coveredGateways()); body.put("unresolvedGatewayValues", result.unresolvedGatewayValues());
        body.put("notEnrolledGatewayValues", result.notEnrolledGatewayValues());
        body.put("identityFactsRecorded", result.identityFactsRecorded()); body.put("coverageRecomputed", result.coverageRecomputed());
        body.put("valueSetsStored", result.valueSetsStored());
        // The closed word of the limit that stopped a LIMIT_EXCEEDED file and the number in force when it did (ROU-L14); absent for every other answer.
        if (result.limit() != null) { body.put("limit", result.limit().name()); body.put("limitValue", result.limitValue()); }
        int status = switch (result.outcome()) {
            case ACCEPTED, SUPERSEDED -> 201;
            case ALREADY_INGESTED -> 200;
            case DAY_OVERLAP, DAY_SEALED -> 409;
            case LIMIT_EXCEEDED -> 413;
            case POLICY_NOT_FOUND -> 404;
            case DAY_MISMATCH, EMPTY_DAY, UNREADABLE, MAPPING_INCOMPLETE, VENDOR_NOT_EVALUABLE, NO_COVERED_GATEWAY -> 422;
        };
        if (status >= 400) body.put("error", result.reason());
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new PolicyResponse(body));
    }

    private boolean canManage(HttpServletRequest request) {
        String actor = actor(request);
        return actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor, com.securityexpert.nexus.ui2.service.security.ActionRegistry.POLICY_OFFLINE_WRITE_ROLES, Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    private boolean canConfirm(HttpServletRequest request) {
        String actor = actor(request);
        return actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor, Set.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    private static String actor(HttpServletRequest request) { return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE); }
    private static ResponseEntity<?> ok(Map<String, Object> body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body)); }
    private static ResponseEntity<?> error(int code, String message) { return ResponseEntity.status(code).cacheControl(CacheControl.noStore()).body(Map.of("error", message)); }
}
