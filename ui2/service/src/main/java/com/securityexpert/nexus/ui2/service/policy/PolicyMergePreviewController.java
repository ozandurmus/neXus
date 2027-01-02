package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rulechange.PolicyEditFormatSettingsRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.EditPlanner;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * "Show the merged rule": what writing the merge of one I5 insight would do to the stored policy (decision record of
 * 2026-12-27, policy editing engine, amendment "rule writing"), and the job made from the same plan
 * (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md section 2). The finding is taken from the merge analysis of the stored
 * policy, so no rule, name or place comes from the client. The preview stores nothing; a job is stored and needs its approval.
 * Nothing is sent to a manager here. The answer holds addresses and object names, so it has the permission of the narrowing's write preview and is never
 * given to a masked view.
 */
@RestController
public final class PolicyMergePreviewController {

    private static final Set<String> KEYS = Set.of("insightId", "requestNumber", "collectedAt");
    private static final Set<String> JOB_KEYS = Set.of("insightId", "requestNumber", "collectedAt", "name", "rehearsal");
    private static final Pattern REQUEST_NUMBER = Pattern.compile("[A-Za-z0-9_/.:-]{1,40}");

    private final PolicyQueryService policies;
    private final PolicyBulkhead heavy;
    private final EditPlanner planner;
    /** The stored name formats; the defaults in the code while nothing is stored. */
    private final Supplier<EditFormats> formats;
    private final ActionRegistry actions = new ActionRegistry();
    /** Null where the rule change module is not there; no job can be made then. */
    private RuleWriteJobs ruleWriteJobs;
    private RbacEvaluator rbac;

    @Autowired(required = false)
    void setRuleWriteJobs(RuleWriteJobs jobs) {
        this.ruleWriteJobs = jobs;
    }

    @Autowired(required = false)
    void setRbac(RbacEvaluator rbac) {
        this.rbac = rbac;
    }

    /** The finding of a request with everything a plan needs. */
    private record Asked(PolicySnapshot snapshot, String insightId, MergeOrder order, List<CpObjectInventory> inventories) {
    }

    @Autowired
    public PolicyMergePreviewController(PolicyQueryService policies, PolicyBulkhead heavy, EditPlanner planner,
            ObjectProvider<TransactionBoundary> transactions) {
        this(policies, heavy, planner, stored(transactions.getIfAvailable()));
    }

    PolicyMergePreviewController(PolicyQueryService policies, PolicyBulkhead heavy, EditPlanner planner,
            Supplier<EditFormats> formats) {
        this.policies = policies;
        this.heavy = heavy;
        this.planner = planner;
        this.formats = formats;
    }

    private static Supplier<EditFormats> stored(TransactionBoundary boundary) {
        return boundary == null ? () -> EditFormats.DEFAULTS : new PolicyEditFormatSettingsRepository(boundary)::effective;
    }

    /** {@code collectedAt}: the policy age of the insight on the screen; another stored policy is then refused. */
    @PostMapping("/api/v2/policy/policies/{id}/merge-preview")
    public ResponseEntity<?> preview(@PathVariable String id, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        return withFinding(id, body, KEYS, request, asked -> {
            var metadata = asked.snapshot().metadata();
            var plan = planner.planMerge(asked.order(), asked.snapshot(), asked.inventories(), formats.get().names());
            var answer = new LinkedHashMap<String, Object>();
            answer.put("vendor", metadata.vendor());
            answer.put("policy", Map.of("id", metadata.id(), "name", metadata.name()));
            answer.put("dataTime", metadata.collectedAt());
            answer.put("insightId", asked.insightId());
            answer.put("plan", plan);
            answer.put("writing", writing(metadata, request));
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(answer));
        });
    }

    /** Whether the screen offers the job: {@code available}, else {@code reason}, the code word of what is in the way. */
    private Map<String, Object> writing(PolicySnapshot.Metadata metadata, HttpServletRequest request) {
        String reason;
        if ("Global".equalsIgnoreCase(metadata.containerName()) || "Global".equalsIgnoreCase(metadata.containerId())) {
            reason = "GLOBAL_DOMAIN";
        } else if (ruleWriteJobs == null) {
            reason = "MERGE_WRITING_OFF";
        } else if (!mayMakeRuleJob(request, (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE))) {
            reason = "NOT_PERMITTED";
        } else {
            reason = ruleWriteJobs.whyNoMerge(metadata.sourceId(), metadata.containerName());
        }
        return reason == null ? Map.of("available", true) : Map.of("available", false, "reason", reason);
    }

    /**
     * The same finding, planned again and kept as a rule change job: {@code name} and {@code rehearsal} (true unless false)
     * come on top of the preview's keys. Needs the rule change job permission as well.
     */
    @PostMapping("/api/v2/policy/policies/{id}/merge-job")
    public ResponseEntity<?> job(@PathVariable String id, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (!mayMakeRuleJob(request, actor)) {
            return refuse(403, "ADMIN_REQUIRED", "Your role may not make a rule change job.");
        }
        if (body != null && (body.get("name") != null && !(body.get("name") instanceof String)
                || body.get("rehearsal") != null && !(body.get("rehearsal") instanceof Boolean))) {
            return refuse(400, "MERGE_REQUEST_INVALID", "The request was not accepted.");
        }
        return withFinding(id, body, JOB_KEYS, request, asked -> {
            var answer = ruleWriteJobs.createMerge(asked.order(), asked.snapshot(), asked.inventories(), formats.get().names(),
                    new RuleWriteJobs.Settings((String) body.get("name"), null, !Boolean.FALSE.equals(body.get("rehearsal")),
                            actor));
            return ResponseEntity.status(answer.status()).cacheControl(CacheControl.noStore())
                    .body(answer.status() == 201 ? new PolicyResponse(answer.body()) : answer.body());
        });
    }

    private boolean mayMakeRuleJob(HttpServletRequest request, String actor) {
        return ruleWriteJobs != null && rbac != null && actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && rbac.evaluateAny(actor, actions.find(ActionRegistry.CHANGE_RULE_JOB_WRITE).orElseThrow().requiredRoleTokens(),
                        Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    /** The checks both routes share: the caller, the request, the stored policy and the finding in it as it is now. */
    private ResponseEntity<?> withFinding(String id, Map<String, Object> body, Set<String> keys, HttpServletRequest request,
            Function<Asked, ResponseEntity<?>> then) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return refuse(403, "ADMIN_REQUIRED", "Your role may not see what would be written.");
        }
        if (!plain(id) || body == null || !keys.containsAll(body.keySet()) || !(body.get("insightId") instanceof String insightId)
                || !plain(insightId) || body.get("collectedAt") != null && !(body.get("collectedAt") instanceof String)) {
            return refuse(400, "MERGE_REQUEST_INVALID", "The request was not accepted.");
        }
        if (!(body.get("requestNumber") instanceof String number) || !REQUEST_NUMBER.matcher(number).matches()) {
            return refuse(400, "REQUEST_NUMBER_INVALID", "The request number is 1 to 40 letters, digits or _ / . : -");
        }
        return heavy.run(() -> {
            var snapshot = policies.find(id).orElse(null);
            if (snapshot == null) return refuse(404, "POLICY_NOT_FOUND", "No stored collection of this policy was found.");
            var metadata = snapshot.metadata();
            if (body.get("collectedAt") != null && !body.get("collectedAt").equals(metadata.collectedAt())) {
                return refuse(409, "POLICY_CHANGED", "The policy was collected again since this insight was shown. Open the insight again.");
            }
            if (!"CP".equals(metadata.vendor())) {
                return refuse(409, "NOT_CHECK_POINT", "Only a merge of Check Point rules can be shown.");
            }
            var finding = policies.mergeFinding(snapshot, insightId).orElse(null);
            if (finding == null) {
                return refuse(409, "INSIGHT_GONE", "This merge is no longer a finding of the stored policy. Open the insights again.");
            }
            if (!PolicyMerge.OFFERED.contains(finding.result())) {
                return refuse(409, "INSIGHT_NOT_PROVEN", "Whether these rules can be merged is not proven, so there is no merged rule to show.");
            }
            var order = new MergeOrder(List.of(finding.surviving().id(), finding.merged().id()), finding.differingCell(), number);
            return then.apply(new Asked(snapshot, insightId, order,
                    policies.objectInventories(metadata.sourceId(), metadata.containerId())));
        });
    }

    private static boolean plain(String id) {
        return id != null && !id.isBlank() && id.length() <= 200 && id.chars().noneMatch(Character::isISOControl);
    }

    private static ResponseEntity<?> refuse(int status, String code, String message) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("code", code, "message", message));
    }
}
