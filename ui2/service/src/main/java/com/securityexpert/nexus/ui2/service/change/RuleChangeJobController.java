package com.securityexpert.nexus.ui2.service.change;

import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The rule change job routes ({@link RuleChangeJobApi}): {@code change_rule_job_read} (security_admin, operation_admin and
 * aiview masked), {@code change_rule_job_write} and {@code change_rule_job_export} (security_admin, operation_admin). None
 * of them contacts a manager or a device.
 */
@RestController
public final class RuleChangeJobController {

    private static final String BASE = "/api/v2/change/rule-jobs";

    private final RuleChangeJobService service;

    public RuleChangeJobController(RuleChangeJobService service) {
        this.service = service;
    }

    @GetMapping(BASE)
    public ResponseEntity<RuleChangeJobResponse> list(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return answer(200, masked, () -> service.list(masked));
    }

    @GetMapping(BASE + "/{jobId}")
    public ResponseEntity<RuleChangeJobResponse> read(@PathVariable("jobId") String jobId, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return answer(200, masked, () -> service.read(jobId, masked));
    }

    @PostMapping(BASE)
    public ResponseEntity<RuleChangeJobResponse> create(@RequestBody RuleChangeJobApi.JobRequest body,
            HttpServletRequest request) {
        return write(201, request, () -> service.create(body, actor(request)));
    }

    @PutMapping(BASE + "/{jobId}")
    public ResponseEntity<RuleChangeJobResponse> change(@PathVariable("jobId") String jobId,
            @RequestBody RuleChangeJobApi.JobRequest body, HttpServletRequest request) {
        return write(200, request, () -> service.change(jobId, body, actor(request)));
    }

    @PostMapping(BASE + "/{jobId}/ticks")
    public ResponseEntity<RuleChangeJobResponse> tick(@PathVariable("jobId") String jobId,
            @RequestBody RuleChangeJobApi.TickRequest body, HttpServletRequest request) {
        return write(200, request, () -> service.tick(jobId, body, actor(request)));
    }

    @PostMapping(BASE + "/{jobId}/cancel")
    public ResponseEntity<RuleChangeJobResponse> cancel(@PathVariable("jobId") String jobId, HttpServletRequest request) {
        return write(200, request, () -> service.cancel(jobId, actor(request)));
    }

    @GetMapping(BASE + "/{jobId}/export.xlsx")
    public ResponseEntity<?> export(@PathVariable("jobId") String jobId, HttpServletRequest request) {
        // The workbook holds real names: never for the replay viewer, whatever the action table says.
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return ResponseEntity.status(403).build();
        try {
            byte[] workbook = service.export(jobId, actor(request));
            return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.CONTENT_TYPE, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"rule-change-rules.xlsx\"")
                    .body(workbook);
        } catch (RuleChangeJobService.Refusal refusal) {
            return ResponseEntity.status(refusal.status()).cacheControl(CacheControl.noStore())
                    .body(new RuleChangeJobResponse(refusal.body(), false));
        }
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    /** A write answers unmasked: the replay viewer holds no write action, and is refused here as well. */
    private static ResponseEntity<RuleChangeJobResponse> write(int status, HttpServletRequest request, Supplier<Object> work) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return ResponseEntity.status(403).build();
        return answer(status, false, work);
    }

    private static ResponseEntity<RuleChangeJobResponse> answer(int status, boolean masked, Supplier<Object> work) {
        Object body;
        try {
            body = work.get();
        } catch (RuleChangeJobService.Refusal refusal) {
            status = refusal.status();
            body = refusal.body();
        } catch (RuleListResolver.Refusal refusal) {
            status = 400;
            body = java.util.Map.of("error", refusal.code());
        }
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new RuleChangeJobResponse(body, masked));
    }
}
