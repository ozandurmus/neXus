package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.security.*;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.platform.*;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.tomcat.util.http.fileupload.*;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.Semaphore;

@RestController
public final class OfflineAnalysisController {
    private final PolicyQueryService policies;
    private final OfflineAnalysisService analyses;
    private final RbacEvaluator rbac;
    private final ObjectMapper json = new ObjectMapper();
    private final Semaphore uploads = new Semaphore(1);
    private final PolicyBulkhead heavy;
    private final OfflineRuleBinder binder;
    /** Null in the tests that need no cleanup run. */
    private final PolicyCleanupRunService cleanupRuns;
    private final ActionRegistry actions = new ActionRegistry();
    /** What the practical rule-tightening proposal may know about addresses. */
    private final RuleTighteningPractical.Facts facts;
    /** The editing engine's planner; null in the tests that need no write preview. */
    private com.securityexpert.nexus.ui2.platform.policyedit.EditPlanner planner;
    @org.springframework.beans.factory.annotation.Autowired
    void setEditPlanner(com.securityexpert.nexus.ui2.platform.policyedit.EditPlanner planner) { this.planner = planner; }
    /** Makes the job from a preview; null in the tests that need none. */
    private com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs ruleWriteJobs;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setRuleWriteJobs(com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs jobs) { this.ruleWriteJobs = jobs; }
    /** The stored name formats and label text; the defaults in the code while nothing is stored. */
    private java.util.function.Supplier<com.securityexpert.nexus.ui2.platform.policyedit.EditFormats> formats =
            () -> com.securityexpert.nexus.ui2.platform.policyedit.EditFormats.DEFAULTS;
    @org.springframework.beans.factory.annotation.Autowired
    void setFormatSettings(org.springframework.beans.factory.ObjectProvider<com.securityexpert.nexus.ui2.persistence.TransactionBoundary> transactions) {
        var boundary = transactions.getIfAvailable();
        if (boundary != null) setFormats(new com.securityexpert.nexus.ui2.persistence.rulechange.PolicyEditFormatSettingsRepository(boundary)::effective);
    }
    void setFormats(java.util.function.Supplier<com.securityexpert.nexus.ui2.platform.policyedit.EditFormats> formats) { this.formats = formats; }
    public OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac) {
        this(policies, analyses, rbac, new PolicyBulkhead());
    }
    public OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac, PolicyBulkhead heavy) {
        this(policies, analyses, rbac, heavy, new OfflineRuleBinder(policies));
    }
    public OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac, PolicyBulkhead heavy, OfflineRuleBinder binder) {
        this(policies, analyses, rbac, heavy, binder, null);
    }
    public OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac, PolicyBulkhead heavy, OfflineRuleBinder binder,
            PolicyCleanupRunService cleanupRuns) {
        this(policies, analyses, rbac, heavy, binder, cleanupRuns, RuleTighteningPractical.Facts.NONE);
    }
    @org.springframework.beans.factory.annotation.Autowired
    public OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac, PolicyBulkhead heavy, OfflineRuleBinder binder,
            PolicyCleanupRunService cleanupRuns,
            org.springframework.beans.factory.ObjectProvider<com.securityexpert.nexus.ui2.persistence.TransactionBoundary> transactions,
            org.springframework.beans.factory.ObjectProvider<com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository> ipam) {
        this(policies, analyses, rbac, heavy, binder, cleanupRuns, RuleTighteningPractical.stored(transactions.getIfAvailable(), ipam.getIfAvailable()));
    }
    OfflineAnalysisController(PolicyQueryService policies, OfflineAnalysisService analyses, RbacEvaluator rbac, PolicyBulkhead heavy, OfflineRuleBinder binder,
            PolicyCleanupRunService cleanupRuns, RuleTighteningPractical.Facts facts) {
        this.facts = facts;
        this.policies = policies; this.analyses = analyses; this.rbac = rbac; this.heavy = heavy; this.binder = binder; this.cleanupRuns = cleanupRuns;
    }
    @GetMapping("/api/v2/policy/policies/{id}/offline-analyses")
    public ResponseEntity<?> list(@PathVariable String id, @RequestParam(defaultValue = "0") int page, HttpServletRequest request) {
        if (page < 0 || page > 10000) return error(400, "INVALID_PAGE");
        return ok(Map.of("analyses", analyses.list(id, page), "canManage", canManage(request)));
    }
    @GetMapping("/api/v2/policy/offline-analyses/{id}")
    public ResponseEntity<?> read(@PathVariable String id) {
        return analyses.find(id).<ResponseEntity<?>>map(OfflineAnalysisController::ok).orElseGet(() -> error(404, "ANALYSIS_NOT_FOUND"));
    }
    @DeleteMapping("/api/v2/policy/offline-analyses/{id}")
    public ResponseEntity<?> delete(@PathVariable String id, HttpServletRequest request) {
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        return analyses.delete(id, actor(request)) ? ok(Map.of("deleted", true)) : error(404, "ANALYSIS_NOT_FOUND");
    }
    @PostMapping(path = "/api/v2/policy/policies/{id}/offline-analyses", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> upload(@PathVariable String id, HttpServletRequest request) {
        record Analysed(String filename, Map<String, Object> result) {}
        var snapshot = new java.util.concurrent.atomic.AtomicReference<com.securityexpert.nexus.ui2.policy.PolicySnapshot>();
        return guardedUpload(request, () -> {
            var found = policies.find(id);
            if (found.isEmpty()) return error(404, "POLICY_NOT_FOUND");
            snapshot.set(found.get()); return null;
        }, (mapping, filename, csv) -> {
            String ruleId = mapping.remove("ruleId");
            return new Analysed(filename, OfflineAnalysis.analyze(snapshot.get(), csv, mapping, ruleId));
        }, done -> {
            String analysis = analyses.save(id, actor(request), done.filename(), done.result());
            return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(new PolicyResponse(Map.of("id", analysis)));
        });
    }
    /**
     * Narrower rules for one broad allow rule, from one uploaded log ({@link RuleTighteningAnalysis}). The answer is returned once and
     * never stored: it holds observed addresses, so it goes only to the roles that may upload a log, never to a masked view.
     */
    @PostMapping(path = "/api/v2/policy/policies/{id}/rule-tightening", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> tighten(@PathVariable String id, HttpServletRequest request) {
        var snapshot = new java.util.concurrent.atomic.AtomicReference<com.securityexpert.nexus.ui2.policy.PolicySnapshot>();
        return guardedUpload(request, () -> {
            var found = policies.find(id);
            if (found.isEmpty()) return error(404, "POLICY_NOT_FOUND");
            snapshot.set(found.get()); return null;
        }, (mapping, filename, csv) -> {
            var off = RuleTighteningWritePreview.switchedOff(mapping);
            var result = tightening(snapshot.get(), csv, mapping, facts);
            result.put("levelsSha256", RuleTighteningWritePreview.levelsDigest(snapshot.get(), result, off));
            return result;
        }, result -> {
            result.put("resultSha256", PolicyCleanupUploadedLog.resultDigest(snapshot.get(), result));
            result.put("canSendToCleanup", cleanupRuns != null && cleanupRuns.uploadedLogNarrowing() && mayStartCleanup(request));
            return ok(result);
        });
    }
    /**
     * Sends the chosen rules of one rule-tightening result into a NARROWING cleanup run. The result is computed again from the file;
     * no rule comes from the client. It needs both the log upload and the permission to start a cleanup run.
     */
    @PostMapping(path = "/api/v2/policy/policies/{id}/rule-tightening/cleanup-run", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> sendToCleanup(@PathVariable String id, HttpServletRequest request) {
        record Sent(String filename, Map<String, Object> result, PolicyCleanupUploadedLog.Request choice, String waitDays, String resultSha256) {}
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        if (!mayStartCleanup(request)) return refuse(new PolicyProposalService.Refusal(403, "PROPOSAL_WRITE_NOT_PERMITTED",
                "A cleanup run needs the Security Admin or Onboarding Admin role."));
        // Refused before the file is read.
        if (cleanupRuns == null || !cleanupRuns.uploadedLogNarrowing()) return refuse(PolicyCleanupRunService.uploadedLogOff().refusal());
        var snapshot = new java.util.concurrent.atomic.AtomicReference<com.securityexpert.nexus.ui2.policy.PolicySnapshot>();
        return guardedUpload(request, () -> {
            var found = policies.find(id);
            if (found.isEmpty()) return error(404, "POLICY_NOT_FOUND");
            snapshot.set(found.get()); return null;
        }, (mapping, filename, csv) -> {
            // Only the exact proposal can be sent: its choices are exact, which a practical one is not.
            if (mapping.containsKey("practical") || mapping.containsKey("practicalOff")) return new Sent(filename, null, null, null, null);
            var choice = new PolicyCleanupUploadedLog.Request(mapping.remove("choice"), mapping.remove("positions"), mapping.remove("reason"));
            String waitDays = mapping.remove("waitDays"), resultSha256 = mapping.remove("resultSha256");
            return new Sent(filename, tightening(snapshot.get(), csv, mapping, facts), choice, waitDays, resultSha256);
        }, sent -> {
            if (sent.result() == null) return refuse(new PolicyProposalService.Refusal(400, "PRACTICAL_NOT_SENDABLE",
                    "Only the exact proposal can be sent into a cleanup run."));
            // A newer policy, another file, maxRules or maxEntries gives other rules: a position would then name another rule.
            if (!PolicyCleanupUploadedLog.resultDigest(snapshot.get(), sent.result()).equals(sent.resultSha256())) {
                return refuse(new PolicyProposalService.Refusal(409, "RESULT_CHANGED",
                        "The result differs from the one the rules were chosen from. Run the analysis again."));
            }
            var chosen = PolicyCleanupUploadedLog.choose(snapshot.get(), sent.result(), sent.choice());
            if (chosen.refusal() != null) return refuse(chosen.refusal().refusal());
            var answer = cleanupRuns.createFromUploadedLog(actor(request), id, sent.filename(), chosen.record(), sent.waitDays());
            if (!answer.isOk()) return refuse(answer.refusal());
            return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(new PolicyResponse(answer.body()));
        });
    }
    /** The chosen rules of one narrowing as an order, with the stored policy it was computed on and the stored formats. */
    private record FromNarrowing(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot,
            RuleTighteningWritePreview.Request chosen, RuleTighteningWritePreview.Ordered ordered,
            com.securityexpert.nexus.ui2.platform.policyedit.EditFormats stored) {
        List<com.securityexpert.nexus.ui2.policy.CpObjectInventory> inventories(PolicyQueryService policies) {
            return policies.objectInventories(snapshot.metadata().sourceId(), snapshot.metadata().containerId());
        }
        Map<String, String> labels() {
            return Map.of(RuleTighteningWritePreview.LABEL_KEY, stored.labelText());
        }
    }

    /**
     * Computes the narrowing again from the file and builds the order of the chosen rules, for the preview and for the job
     * made from it. {@code own} takes the caller's own keys out of the mapping before the analysis reads it.
     */
    private ResponseEntity<?> fromNarrowing(String id, HttpServletRequest request,
            java.util.function.Consumer<Map<String, String>> own,
            java.util.function.Function<FromNarrowing, ResponseEntity<?>> then) {
        record Again(Map<String, Object> result, RuleTighteningWritePreview.Read read, String levelsSha256) {}
        var snapshot = new java.util.concurrent.atomic.AtomicReference<com.securityexpert.nexus.ui2.policy.PolicySnapshot>();
        return guardedUpload(request, () -> {
            var found = policies.find(id);
            if (found.isEmpty()) return error(404, "POLICY_NOT_FOUND");
            snapshot.set(found.get()); return null;
        }, (mapping, filename, csv) -> {
            own.accept(mapping);
            var read = RuleTighteningWritePreview.take(mapping, java.time.LocalDate.now());
            if (read.refusal() != null) return new Again(null, read, null);
            var off = RuleTighteningWritePreview.switchedOff(mapping);
            var result = tightening(snapshot.get(), csv, mapping, facts);
            return new Again(result, read, RuleTighteningWritePreview.levelsDigest(snapshot.get(), result, off));
        }, again -> {
            if (again.result() == null) return refuse(again.read().refusal());
            var chosen = again.read().request();
            // A newer policy, another file or other switches give other rules: a position would then name another rule.
            if (!again.levelsSha256().equals(chosen.resultSha256())) {
                return refuse(new PolicyProposalService.Refusal(409, "RESULT_CHANGED",
                        "The result differs from the one the rules were chosen from. Run the analysis again."));
            }
            var ordered = RuleTighteningWritePreview.order(snapshot.get(), again.result(), chosen);
            if (ordered.refusal() != null) return refuse(ordered.refusal());
            return then.apply(new FromNarrowing(snapshot.get(), chosen, ordered, formats.get()));
        });
    }

    /**
     * What writing the chosen rules of one level would do to the stored policy. The narrowing is computed again from the file, so
     * no rule, name or place comes from the client. Nothing is stored, no job is made and nothing is sent to a manager. The answer
     * holds addresses and object names, so it goes only to the roles that may upload a log, never to a masked view.
     */
    @PostMapping(path = "/api/v2/policy/policies/{id}/rule-tightening/write-preview", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> writePreview(@PathVariable String id, HttpServletRequest request) {
        return fromNarrowing(id, request, mapping -> { }, made -> {
            var snapshot = made.snapshot();
            var metadata = snapshot.metadata();
            boolean paloAlto = "PAN".equals(metadata.vendor());
            var inventories = paloAlto ? List.<com.securityexpert.nexus.ui2.policy.CpObjectInventory>of() : made.inventories(policies);
            var plan = paloAlto
                    ? planner.planPanorama(made.ordered().order(), snapshot, policies.panoramaPlanObjects(snapshot),
                            made.stored().names(), made.labels())
                    : planner.plan(made.ordered().order(), snapshot, inventories, made.stored().names(), made.labels());
            var anchor = new LinkedHashMap<String, Object>();
            anchor.put("uid", made.ordered().anchor().uuid());
            anchor.put("number", made.ordered().anchor().number());
            anchor.put("name", made.ordered().anchor().name());
            var body = new LinkedHashMap<String, Object>();
            body.put("vendor", metadata.vendor());
            body.put("policy", Map.of("id", metadata.id(), "name", metadata.name()));
            body.put("layer", layerOf(snapshot, made.ordered().anchor()));
            body.put("dataTime", metadata.collectedAt());
            body.put("level", made.chosen().level());
            body.put("anchor", anchor);
            body.put("plan", plan);
            body.put("writing", writing(request, metadata.vendor()));
            if ("CP".equals(metadata.vendor())) body.put("objectLists", objectLists(request, metadata, inventories));
            return ok(body);
        });
    }

    /**
     * The same upload as the preview, kept as a rule change job (RULE_CHANGE_JOBS_CONTRACT_V2 sections 4 and 5): {@code name}
     * and {@code rehearsal} (true unless "false") come on top of the preview's keys. Needs the rule change job permission
     * as well. Nothing is sent to a manager.
     */
    @PostMapping(path = "/api/v2/policy/policies/{id}/rule-tightening/write-job", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> writeJob(@PathVariable String id, HttpServletRequest request) {
        String actor = actor(request);
        if (!mayMakeRuleJob(request)) return error(403, "ADMIN_REQUIRED");
        var own = new java.util.HashMap<String, String>();
        return fromNarrowing(id, request, mapping -> {
            for (String key : List.of("name", "rehearsal")) own.put(key, mapping.remove(key));
        }, made -> {
            var asked = new com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs.Settings(own.get("name"),
                    made.chosen().level(), !"false".equals(own.get("rehearsal")), actor);
            var answer = "PAN".equals(made.snapshot().metadata().vendor())
                    ? ruleWriteJobs.createPanorama(made.ordered().order(), made.snapshot(),
                            policies.panoramaPlanObjects(made.snapshot()), made.stored().names(), made.labels(), asked)
                    : ruleWriteJobs.create(made.ordered().order(), made.snapshot(), made.inventories(policies),
                            made.stored().names(), made.labels(), asked);
            return ResponseEntity.status(answer.status()).cacheControl(CacheControl.noStore())
                    .body(answer.status() == 201 ? new PolicyResponse(answer.body()) : answer.body());
        });
    }
    private boolean mayMakeRuleJob(HttpServletRequest request) {
        String actor = actor(request);
        return ruleWriteJobs != null && actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && rbac.evaluateAny(actor, actions.find(ActionRegistry.CHANGE_RULE_JOB_WRITE).orElseThrow().requiredRoleTokens(),
                        Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    /** Whether this person may make the job from this preview; what the plan itself refuses stands in the plan. */
    private Map<String, Object> writing(HttpServletRequest request, String vendor) {
        // The preview makes the rehearsal of a Palo Alto order; its real run is made from the finished rehearsal.
        if ("PAN".equals(vendor)) {
            return mayMakeRuleJob(request) ? Map.of("available", true, "rehearsal", true)
                    : Map.of("available", false, "reason", "NOT_PERMITTED", "rehearsal", false);
        }
        if (!"CP".equals(vendor)) return Map.of("available", false, "reason", "NOT_CHECK_POINT");
        return mayMakeRuleJob(request) ? Map.of("available", true) : Map.of("available", false, "reason", "NOT_PERMITTED");
    }
    /** The list types the plan chooses existing objects from. */
    private static final List<String> PLAN_OBJECT_TYPES =
            List.of("hosts", "networks", "address-ranges", "services-tcp", "services-udp");
    /**
     * The age of the policy domain's stored lists, for the preview's hint: the oldest read of the types the plan uses, and
     * no value when one of them was never read whole. {@code canRefresh}: this person may start a policy read.
     */
    private Map<String, Object> objectLists(HttpServletRequest request,
            com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata metadata,
            List<com.securityexpert.nexus.ui2.policy.CpObjectInventory> inventories) {
        var answer = new LinkedHashMap<String, Object>();
        answer.put("sourceId", metadata.sourceId());
        answer.put("domainRef", metadata.containerId());
        answer.put("readAt", objectListsReadAt(metadata.containerId(), inventories));
        String actor = actor(request);
        answer.put("canRefresh", actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && rbac.evaluateAny(actor, ActionRegistry.POLICY_COLLECT_ROLES, Instant.now()).outcome() == AuthzOutcome.PERMITTED);
        return answer;
    }
    static String objectListsReadAt(String domain, List<com.securityexpert.nexus.ui2.policy.CpObjectInventory> inventories) {
        Instant oldest = null;
        for (String type : PLAN_OBJECT_TYPES) {
            var parts = inventories.stream().filter(i -> i.containerId().equals(domain) && i.type().equals(type)).toList();
            if (parts.isEmpty()) return null;
            for (var part : parts) {
                if (!"RESOLVED".equals(part.status())) return null;
                Instant at;
                try { at = Instant.parse(part.collectedAt()); }
                catch (RuntimeException unreadable) { return null; }
                if (oldest == null || at.isBefore(oldest)) oldest = at;
            }
        }
        return oldest.toString();
    }
    private static String layerOf(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot,
            com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule anchor) {
        for (var section : snapshot.sections()) for (var rule : section.rules())
            if (rule == anchor) return com.securityexpert.nexus.ui2.policy.PolicySnapshot.layerName(List.of(section));
        return "";
    }
    private static Map<String, Object> tightening(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot, InputStream csv,
            Map<String, String> mapping, RuleTighteningPractical.Facts facts) throws IOException {
        var practical = RuleTighteningPractical.take(mapping, facts);
        String ruleId = mapping.remove("ruleId"), maxRules = mapping.remove("maxRules"), maxEntries = mapping.remove("maxEntries");
        var limits = RuleTightening.Limits.DEFAULT;
        if (maxRules != null) {
            if (!maxRules.matches("[1-9][0-9]{0,2}") || Integer.parseInt(maxRules) > RuleTightening.Limits.MOST_RULES)
                throw new IllegalArgumentException("CSV_MAPPING: maxRules must be between 1 and " + RuleTightening.Limits.MOST_RULES);
            limits = limits.withMaxRules(Integer.parseInt(maxRules));
        }
        if (maxEntries != null) {
            if (!maxEntries.matches("[1-9][0-9]{0,3}") || Integer.parseInt(maxEntries) > RuleTightening.Limits.MOST_ENTRIES)
                throw new IllegalArgumentException("CSV_MAPPING: maxEntries must be between 1 and " + RuleTightening.Limits.MOST_ENTRIES);
            limits = limits.withMaxEntries(Integer.parseInt(maxEntries));
        }
        return RuleTighteningAnalysis.analyze(snapshot, csv, mapping, ruleId, limits, practical);
    }
    /** The action a cleanup run is started with; never the break-glass root identity, as in {@link PolicyCleanupRunController}. */
    private boolean mayStartCleanup(HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        var decision = rbac.evaluateAny(actor, actions.find(ActionRegistry.POLICY_PROPOSAL_WRITE).orElseThrow().requiredRoleTokens(), Instant.now());
        return decision.outcome() == AuthzOutcome.PERMITTED && !RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
    }
    private static ResponseEntity<?> refuse(PolicyProposalService.Refusal refusal) {
        return ResponseEntity.status(refusal.status()).cacheControl(CacheControl.noStore())
            .body(Map.of("code", refusal.code(), "error", refusal.code(), "message", refusal.message()));
    }
    /** Most policies one upload may be split into; each analysis is held until all are computed, then stored. */
    static final int MAX_POLICIES_PER_UPLOAD = 50;
    private static final java.util.regex.Pattern UPLOAD_ID = java.util.regex.Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    /**
     * An upload that names its policy by rule identity (ROU ledger amendment D17): the mapping carries a {@code rule} column and the
     * service gives each row to the stored policy that holds that rule. One upload may become several analyses that share an upload id.
     * Without a rule column there is nothing to bind by and the request is refused with {@code POLICY_REQUIRED}: that case keeps the
     * policy-bound route above.
     */
    @PostMapping(path = "/api/v2/policy/offline-analyses", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<?> uploadBound(HttpServletRequest request) {
        record Bound(String filename, String uploadId, OfflineRuleBinder.Result result, List<Map<String, Object>> results, long otherRuleRows) {}
        return guardedUpload(request, () -> null, (mapping, filename, csv) -> {
            String ruleId = mapping.remove("ruleId");
            var bound = binder.bind(csv, mapping);
            if (bound.buckets().size() > MAX_POLICIES_PER_UPLOAD)
                throw new IllegalArgumentException("BIND_POLICY_LIMIT: more than " + MAX_POLICIES_PER_UPLOAD + " policies in one upload; split the file");
            String uploadId = UUID.randomUUID().toString();
            var results = new ArrayList<Map<String, Object>>(); long otherRuleRows = 0;
            var ordered = new ArrayList<>(bound.buckets().values());
            ordered.sort(Comparator.comparingLong((OfflineRuleBinder.Bucket b) -> b.flows).reversed().thenComparing(b -> b.policyId));
            for (var bucket : ordered) {
                var snapshot = policies.find(bucket.policyId);
                if (snapshot.isEmpty() || ruleId != null && !holds(snapshot.get(), ruleId)) { otherRuleRows += bucket.rows; bucket.take(); continue; }
                var result = new LinkedHashMap<>(OfflineAnalysis.analyze(snapshot.get(), new ByteArrayInputStream(bucket.take()), mapping, ruleId));
                var binding = new LinkedHashMap<String, Object>();
                binding.put("uploadId", uploadId); binding.put("policyRows", bucket.rows); binding.put("policyFlows", bucket.flows);
                binding.put("totalRows", bound.totalRows()); binding.put("totalFlows", bound.totalFlows());
                binding.put("rows", bound.rows()); binding.put("flows", bound.flows()); binding.put("storedPolicies", bound.storedPolicies());
                binding.put("policiesInUpload", bound.buckets().size());
                result.put("binding", binding);
                results.add(result);
            }
            return new Bound(filename, uploadId, bound, results, otherRuleRows);
        }, done -> {
            var saved = new ArrayList<Map<String, Object>>();
            for (var result : done.results()) {
                String analysis = analyses.save((String) result.get("policyId"), actor(request), done.filename(), result);
                saved.add(Map.of("id", analysis, "policyId", result.get("policyId"), "rowCount", result.get("rowCount"),
                    "flowCount", result.get("flowCount"), "attributedFlows", result.get("attributedFlows")));
            }
            var binding = new LinkedHashMap<String, Object>();
            binding.put("totalRows", done.result().totalRows()); binding.put("totalFlows", done.result().totalFlows());
            binding.put("rows", done.result().rows()); binding.put("flows", done.result().flows());
            binding.put("storedPolicies", done.result().storedPolicies()); binding.put("otherRuleRows", done.otherRuleRows());
            var body = new LinkedHashMap<String, Object>();
            body.put("id", saved.isEmpty() ? "" : saved.get(0).get("id")); body.put("uploadId", done.uploadId());
            body.put("analyses", saved); body.put("binding", binding);
            return ResponseEntity.status(saved.isEmpty() ? 200 : 201).cacheControl(CacheControl.noStore()).body(new PolicyResponse(body));
        });
    }
    /** The analyses one upload was split into. */
    @GetMapping("/api/v2/policy/offline-analyses")
    public ResponseEntity<?> listUpload(@RequestParam("upload") String upload) {
        if (!UPLOAD_ID.matcher(upload).matches()) return error(400, "INVALID_UPLOAD");
        return ok(Map.of("analyses", analyses.listByUpload(upload)));
    }
    private static boolean holds(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot, String ruleId) {
        for (var section : snapshot.sections()) for (var rule : section.rules()) if (ruleId.equals(rule.id()) || ruleId.equals(rule.uuid())) return true;
        return false;
    }

    /** Reads the mapping, then the file, of one multipart upload; runs {@code compute} on the CSV stream and {@code finish} on its result. */
    private interface Compute<T> { T run(Map<String, String> mapping, String filename, InputStream csv) throws IOException; }
    private <T> ResponseEntity<?> guardedUpload(HttpServletRequest request, java.util.function.Supplier<ResponseEntity<?>> precheck,
            Compute<T> compute, java.util.function.Function<T, ResponseEntity<?>> finish) {
        if (!canManage(request)) return error(403, "ADMIN_REQUIRED");
        if (!uploads.tryAcquire()) return error(429, "ANALYSIS_BUSY: retry after the current upload completes");
        var permit = heavy.tryEnter();
        if (permit == null) { uploads.release(); return PolicyBulkhead.busy(); }
        try {
            var refused = precheck.get(); if (refused != null) return refused;
            var upload = new FileUpload(); upload.setSizeMax(OfflineCsv.MAX_BYTES + 65536); upload.setFileSizeMax(OfflineCsv.MAX_BYTES);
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
            T result;
            // A .csv.gz body is inflated while it streams, before the analysis: the 100 MB limit then counts decompressed bytes
            // and the multipart caps above keep bounding the compressed upload.
            try (var stream = file.openStream(); var csv = gzip ? OfflineCsv.gzip(stream) : stream) { result = compute.run(mapping, filename, csv); }
            if (parts.hasNext()) return error(400, "MULTIPART_PARTS: exactly mapping and one file are allowed");
            return finish.apply(result);
        } catch (IllegalArgumentException invalid) {
            String message = invalid.getMessage();
            return error(message != null && message.startsWith("CSV_SIZE_LIMIT") ? 413 : 400,
                message != null && message.matches("(?:CSV_[A-Z_]+|RULE_NOT_FOUND|RULE_AMBIGUOUS|RULE_REQUIRED|SNAPSHOT_IDENTITY|AGGREGATE_LIMIT|POLICY_REQUIRED|BIND_[A-Z_]+): [A-Za-z0-9 ,;./()-]+") ? message : "CSV_INVALID");
        } catch (IOException invalid) {
            // Multipart exceptions may contain filenames or raw data: never echo or log them.
            return error(400, "CSV_UPLOAD_INVALID: UTF-8 CSV only, maximum 100 MB, valid multipart required");
        } finally { permit.close(); uploads.release(); }
    }
    private boolean canManage(HttpServletRequest request) {
        String actor = actor(request);
        return actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor, com.securityexpert.nexus.ui2.service.security.ActionRegistry.POLICY_OFFLINE_WRITE_ROLES, Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    private static String actor(HttpServletRequest request) { return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE); }
    private static ResponseEntity<?> ok(Map<String, Object> body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body)); }
    private static ResponseEntity<?> error(int code, String message) { return ResponseEntity.status(code).cacheControl(CacheControl.noStore()).body(Map.of("error", message)); }
}
