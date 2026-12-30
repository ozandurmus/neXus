package com.securityexpert.nexus.ui2.service.api;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.ModuleEntitlements;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The live view of a job: {@code GET /api/v2/jobs/{id}/live?after=<sequence>}. Read only. The same job-family scope as the
 * transcript; a job outside it reads as absent. The display text is built here at read time from the stored typed fields,
 * and masked for the aiview persona.
 */
@RestController
public final class JobLiveController {
    static final int PAGE = 500;
    /** The live operations of a rule change job whose target is an object's name. */
    private static final Set<String> OBJECT_OPERATIONS = Set.of("create the object", "read an object",
            "look for an object with this address", "look for the name", "an existing object is used",
            "look for the object to settle the answer", "look for the object the rehearsal found",
            "prove the new rules against the narrowed rule");

    private final JobLiveEventRepository events;
    private final JobLogQueryService jobLog;
    private final ModuleEntitlements entitlements;
    private final SubnetPreservingIpMasker ipMasker;
    private final TopologyNamePseudonymizer pseudonymizer;
    private final Clock clock;

    @Autowired
    public JobLiveController(TransactionBoundary tx, JobLogQueryService jobLog, ModuleEntitlements entitlements,
            SubnetPreservingIpMasker ipMasker, TopologyNamePseudonymizer pseudonymizer) {
        this(new JobLiveEventRepository(tx), jobLog, entitlements, ipMasker, pseudonymizer, Clock.systemUTC());
    }

    public JobLiveController(JobLiveEventRepository events, JobLogQueryService jobLog, ModuleEntitlements entitlements,
            SubnetPreservingIpMasker ipMasker, TopologyNamePseudonymizer pseudonymizer, Clock clock) {
        this.events = events;
        this.jobLog = jobLog;
        this.entitlements = entitlements;
        this.ipMasker = ipMasker;
        this.pseudonymizer = pseudonymizer;
        this.clock = clock;
    }

    @GetMapping("/api/v2/jobs/{jobId}/live")
    public ResponseEntity<JobLiveResponse> live(@PathVariable String jobId,
            @RequestParam(name = "after", defaultValue = "0") long after, HttpServletRequest request) {
        // The state is read before the lines: an ended job's answer holds every line written before it ended.
        var state = inScope(jobId, request) ? events.jobState(jobId) : java.util.Optional.<String>empty();
        if (state.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore()).build();
        }
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        var stored = events.after(jobId, Math.max(0, after), PAGE + 1);
        // A rule change job names rules, objects, layers, domains and accounts in a line's target.
        boolean ruleChange = masked && events.ruleChangeJob(jobId);
        List<JobLiveResponse.Line> lines = new ArrayList<>();
        for (var line : stored.subList(0, Math.min(PAGE, stored.size()))) {
            String target = ruleChange ? pseudonym(line.operation(), line.target()) : line.target();
            String text = text(line, target);
            if (masked) {
                // The manager's own words may name a rule or an object in a form no pattern finds: they are left out whole.
                String managers = text.startsWith(RuleChangeLiveLines.MANAGER_WARNING)
                        ? RuleChangeLiveLines.MANAGER_WARNING
                        : text.startsWith(RuleChangeLiveLines.VALIDATION_DETAIL) ? RuleChangeLiveLines.VALIDATION_DETAIL
                        : text.startsWith(RuleChangeLiveLines.DECISION_REASON) ? RuleChangeLiveLines.DECISION_REASON
                        : text.startsWith(RuleChangeLiveLines.MANAGER_REFUSAL) ? RuleChangeLiveLines.MANAGER_REFUSAL
                        : null;
                text = managers != null ? managers + "not shown in the masked view"
                        : pseudonymizer.maskText(ipMasker.maskText(text));
            }
            lines.add(new JobLiveResponse.Line(line.seq(), line.at().toInstant(), line.kind(), text));
        }
        var view = new JobLiveResponse.View(jobId, state.get(), JobState.valueOf(state.get()).isTerminal(),
                clock.instant(), lines, stored.size() > PAGE);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new JobLiveResponse(masked, view));
    }

    /**
     * The name as a masked person sees it, the same token the job page shows for that kind of name. An operation that is
     * not listed here counts as naming a rule, so a new step shows no name either.
     */
    private String pseudonym(String operation, String target) {
        if (target == null || target.isBlank()) return target;
        String step = operation == null ? "" : operation;
        if (step.equals(RuleChangeLiveLines.LOCK_HOLDER) || step.equals(RuleChangeLiveLines.VALIDATION_ANSWER)) {
            return pseudonymizer.maskPolicyName("account", target);
        }
        if (OBJECT_OPERATIONS.contains(step)) return pseudonymizer.maskPolicyName("object", target);
        if (step.equals("read the rulebase of a layer")) return pseudonymizer.maskPolicyName("section", target);
        if (step.equals("read the policy package")) return pseudonymizer.maskPolicyName("policy", target);
        if (step.equals("sign in to Panorama")) return pseudonymizer.maskPolicyName("account", target);
        if (step.startsWith("sign in to the domain") || step.contains("our session") || step.contains("own session")
                || step.contains("configuration lock") || step.contains("commit") || step.endsWith("rulebase")) {
            return pseudonymizer.maskDomainName(target);
        }
        return pseudonymizer.maskPolicyName("rule", target);
    }

    private static String text(JobLiveEventRepository.Line line, String target) {
        return switch (line.kind()) {
            case "sent" -> "→ " + unknown(line.operation())
                    + (target == null ? "" : "  [" + target + "]");
            case "answer" -> "← " + unknown(line.outcome()) + " · " + unknown(line.operation()) + " · "
                    + (line.bytes() == null ? "size unknown" : line.bytes() + " bytes")
                    + (line.durationMs() == null ? "" : String.format(Locale.ROOT, " · %.1f s", line.durationMs() / 1000.0));
            // Only a warning that names somebody has a target.
            default -> (line.detail() == null ? "" : line.detail()) + (target == null ? "" : "  [" + target + "]");
        };
    }

    private static String unknown(String value) {
        return value == null || value.isBlank() ? "UNKNOWN" : value;
    }

    private boolean inScope(String jobId, HttpServletRequest request) {
        if (jobLog == null || entitlements == null) return true;
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        Set<String> entitled = entitlements.entitledModules(actor);
        if (entitlements.entitledToAll(entitled)) return true;
        return jobLog.familyOf(jobId).map(entitled::contains).orElse(false);
    }
}
