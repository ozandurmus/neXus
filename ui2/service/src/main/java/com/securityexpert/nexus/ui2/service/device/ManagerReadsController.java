package com.securityexpert.nexus.ui2.service.device;

import java.time.Clock;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobCancellationRepository;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Manager reads: paused or running (V458). Reading the state is a device read (the masked persona sees it, projected);
 * pausing and resuming need {@code role:security_admin} or {@code role:operation_admin} (the route gate) and are audited.
 * A body names one manager ({@code device_id}) or says {@code all}.
 */
@RestController
public final class ManagerReadsController {

    private final ManagerReadsService service;

    @Autowired
    public ManagerReadsController(TransactionBoundary tx) {
        this(new ManagerReadsService(new ManagerReadPauseRepository(tx), new JobCancellationRepository(tx),
                Clock.systemUTC()));
    }

    ManagerReadsController(ManagerReadsService service) {
        this.service = service;
    }

    public record Request(@JsonProperty("device_id") String deviceId, @JsonProperty("all") Boolean all,
            @JsonProperty("reason") String reason, @JsonProperty("cancel_running") Boolean cancelRunning) {
    }

    @GetMapping("/api/v2/manager-reads")
    public ResponseEntity<Map<String, Object>> state() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.state());
    }

    @PostMapping("/api/v2/manager-reads/pause")
    public ResponseEntity<Map<String, Object>> pause(@RequestBody Request request, HttpServletRequest servletRequest) {
        if (!namesOneTarget(request)) return invalidTarget();
        // The open jobs of the manager are cancelled unless the caller says otherwise.
        return answer(service.pause(request.deviceId(), request.reason(),
                !Boolean.FALSE.equals(request.cancelRunning()), actor(servletRequest)), "paused", "already_paused");
    }

    @PostMapping("/api/v2/manager-reads/resume")
    public ResponseEntity<Map<String, Object>> resume(@RequestBody Request request, HttpServletRequest servletRequest) {
        if (!namesOneTarget(request)) return invalidTarget();
        return answer(service.resume(request.deviceId(), actor(servletRequest)), "resumed", "not_paused");
    }

    /** Exactly one of a device id and {@code all: true}: an empty body must never mean "every manager". */
    private static boolean namesOneTarget(Request request) {
        if (request == null) return false;
        boolean one = request.deviceId() != null && !request.deviceId().isBlank();
        boolean all = Boolean.TRUE.equals(request.all());
        return all ? request.deviceId() == null : one;
    }

    private static ResponseEntity<Map<String, Object>> invalidTarget() {
        return ResponseEntity.badRequest().body(Map.of("error", "INVALID_REQUEST"));
    }

    private static ResponseEntity<Map<String, Object>> answer(ManagerReadsService.Change change, String changedKey,
            String unchangedKey) {
        return switch (change) {
            case ManagerReadsService.Change.Done done -> ResponseEntity.ok(Map.of(changedKey, done.changed(),
                    unchangedKey, done.unchanged(), "cancelled_jobs", done.cancelledJobs()));
            case ManagerReadsService.Change.NotAManager n ->
                    ResponseEntity.status(404).body(Map.of("error", "NOT_A_MANAGEMENT_SERVER"));
            case ManagerReadsService.Change.InvalidReason r ->
                    ResponseEntity.badRequest().body(Map.of("error", "REASON_REQUIRED"));
        };
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }
}
