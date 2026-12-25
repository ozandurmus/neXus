package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository;
import com.securityexpert.nexus.ui2.service.accesspath.AccessPathService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.ReportParameters;
import com.securityexpert.nexus.ui2.service.report.ReportService;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder;
import com.securityexpert.nexus.ui2.service.report.SourceReachView;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * "Source reach" (PO 2026-12-24): a read of stored policy snapshots and stored inventory, computed on request and not
 * stored. A POST only so that the pasted addresses stay out of the request line; it changes nothing. One computation at a
 * time per user, inside the policy bulkhead, with a time limit: past it the answer is a refusal that names the SRC-01
 * report, which has none. The first answer compares each destination with the firewalls on its known path only;
 * {@code allFirewalls} asks for the whole matrix, which comes in parts when the time does not hold it: comparing ends
 * after two thirds of the limit, the rest is for writing, and {@code answeredPolicies} with {@code resume} asks on. Policies are read a few at a time on a few threads inside the one permit.
 * It asks Tufin nothing: {@code tufinRuns} only names access path runs whose stored answers it
 * reads (the same roles that read policies read those).
 */
@RestController
public final class SourceReachController {

    static final String PATH = "/api/v2/policy/source-reach";
    private static final Logger LOG = Logger.getLogger(SourceReachController.class.getName());

    /** Longest {@code resume} text read, and most policy ids of {@code answeredPolicies}. */
    private static final int MAX_RESUME = 20_000;
    private static final int MAX_ANSWERED = 2_000;

    private final Supplier<SourceReachReportBuilder.Source> source;
    private final Supplier<List<DeviceSummaryRecord>> devices;
    private final PolicyBulkhead heavy;
    private final Duration limit;
    private final LongSupplier nanos;
    private final Set<String> running = ConcurrentHashMap.newKeySet();

    @Autowired
    public SourceReachController(PolicyQueryService policies, ObjectProvider<DeviceInventoryRepository> inventory,
            ObjectProvider<DeviceRepository> devices, TopologyNamePseudonymizer names, SubnetPreservingIpMasker addresses,
            PolicyBulkhead heavy, @Value("${ui2.policy.source-reach.time-limit-seconds:30}") long limitSeconds,
            ObjectProvider<TopologyService> topology, ObjectProvider<DcNetworkRepository> dataCenterNetworks,
            ObjectProvider<AccessPathService> accessPath) {
        this(() -> SourceReachReportBuilder.Source.of(policies, inventory.getIfAvailable(), names, addresses,
                        topology.getIfAvailable(), dataCenterNetworks.getIfAvailable(), accessPath.getIfAvailable()),
                () -> {
                    DeviceRepository repository = devices.getIfAvailable();
                    return repository == null ? null : repository.listAll();
                },
                heavy, Duration.ofSeconds(limitSeconds), System::nanoTime);
    }

    /** Test seam: the stored evidence and the clock of the time limit. */
    SourceReachController(Supplier<SourceReachReportBuilder.Source> source, Supplier<List<DeviceSummaryRecord>> devices,
            PolicyBulkhead heavy, Duration limit, LongSupplier nanos) {
        this.source = source;
        this.devices = devices;
        this.heavy = heavy;
        this.limit = limit;
        this.nanos = nanos;
    }

    @PostMapping(PATH)
    public ResponseEntity<?> reach(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        if (!(request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE) instanceof String user)) {
            return refusal(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "No session");
        }
        if (!Set.of("sources", "policyId", "tufinRuns", "allFirewalls", "answeredPolicies", "resume").containsAll(body.keySet())
                || body.entrySet().stream().anyMatch(e -> e.getValue() != null && !typed(e.getKey(), e.getValue()))) {
            return refusal(HttpStatus.BAD_REQUEST, "BAD_REQUEST",
                    "Only sources, policyId, tufinRuns, allFirewalls, answeredPolicies and resume are read");
        }
        SourceReachView.Earlier earlier = null;
        if (body.get("answeredPolicies") != null || body.get("resume") != null) {
            if (!(body.get("answeredPolicies") instanceof List<?> ids && body.get("resume") instanceof String resume)
                    || !Boolean.TRUE.equals(body.get("allFirewalls"))) {
                return refusal(HttpStatus.BAD_REQUEST, "BAD_REQUEST",
                        "answeredPolicies and resume are read together, with allFirewalls");
            }
            earlier = new SourceReachView.Earlier(ids.stream().map(String.class::cast).collect(Collectors.toSet()), resume);
        }
        List<String> tufinRuns = body.get("tufinRuns") instanceof String text && !text.isBlank()
                ? SourceReachView.runIds(text) : List.of();
        if (tufinRuns == null) return refusal(HttpStatus.BAD_REQUEST, "BAD_REQUEST", "Not Tufin run ids");
        String sources = body.get("sources") instanceof String text ? text.strip() : "";
        String policyId = body.get("policyId") instanceof String text && !text.isBlank() ? text.strip() : null;
        if (sources.isEmpty()) return refusal(HttpStatus.BAD_REQUEST, "SOURCE_ADDRESSES_REQUIRED", "Paste at least one source address");
        if (sources.length() > ReportParameters.MAX_SOURCE_TEXT) {
            return refusal(HttpStatus.BAD_REQUEST, "INVALID_SOURCE_ADDRESSES",
                    "The pasted list is longer than " + ReportParameters.MAX_SOURCE_TEXT + " characters");
        }
        if (policyId != null && (policyId.length() > 200 || policyId.chars().anyMatch(Character::isISOControl))) {
            return refusal(HttpStatus.BAD_REQUEST, "BAD_REQUEST", "Not a policy id");
        }
        if (!running.add(user)) {
            return refusal(HttpStatus.TOO_MANY_REQUESTS, "SOURCE_REACH_RUNNING",
                    "Your previous source reach answer is still being computed. Wait for it to end.");
        }
        try {
            var permit = heavy.tryEnter();
            if (permit == null) return PolicyBulkhead.busy();
            try (permit) {
                return compute(sources, policyId, tufinRuns, Boolean.TRUE.equals(body.get("allFirewalls")), earlier,
                        PrivacyMaskingResponseBodyAdvice.isReplayViewer(request));
            }
        } finally {
            running.remove(user);
        }
    }

    /** {@code allFirewalls} is a flag, {@code answeredPolicies} a list of policy ids, everything else a text. */
    private static boolean typed(String key, Object value) {
        return switch (key) {
            case "allFirewalls" -> value instanceof Boolean;
            case "answeredPolicies" -> value instanceof List<?> ids && ids.size() <= MAX_ANSWERED
                    && ids.stream().allMatch(id -> id instanceof String text && text.length() <= 200);
            case "resume" -> value instanceof String text && text.length() <= MAX_RESUME;
            default -> value instanceof String;
        };
    }

    private ResponseEntity<?> compute(String sources, String policyId, List<String> tufinRuns, boolean allFirewalls,
            SourceReachView.Earlier earlier, boolean masked) {
        try {
            SourceReachReportBuilder.Source evidence = source.get();
            List<DeviceSummaryRecord> listed = devices.get();
            if (evidence == null || listed == null) return unavailable();
            long start = nanos.getAsLong();
            long end = start + limit.toNanos();
            long compareEnd = start + limit.toNanos() / 3 * 2;
            Map<String, Object> answer = SourceReachView.of(evidence, listed, sources, policyId, tufinRuns,
                    masked, allFirewalls, SourceReachView.THREADS, Instant.now(), () -> {
                if (nanos.getAsLong() - end > 0) throw new SourceReachView.TimeUp();
            }, () -> nanos.getAsLong() - compareEnd > 0, earlier);
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new SourceReachResponse(answer, masked));
        } catch (SourceReachView.TimeUp late) {
            return refusal(HttpStatus.SERVICE_UNAVAILABLE, "SOURCE_REACH_TIME_LIMIT",
                    "This answer takes longer than the " + limit.toSeconds() + " seconds the screen waits. "
                            + "The SRC-01 report computes the same answer without this limit.");
        } catch (ReportService.Refusal refused) {
            return refusal(HttpStatus.valueOf(refused.status()), refused.code(), refused.getMessage());
        } catch (RuntimeException failure) {
            LOG.warning("source reach could not be computed: " + failure.getClass().getSimpleName());
            return unavailable();
        }
    }

    private static ResponseEntity<?> unavailable() {
        return refusal(HttpStatus.SERVICE_UNAVAILABLE, "SOURCE_REACH_UNAVAILABLE",
                "The stored policies or inventory could not be read. Nothing is known about what the source reaches.");
    }

    private static ResponseEntity<?> refusal(HttpStatus status, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("message", message);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
