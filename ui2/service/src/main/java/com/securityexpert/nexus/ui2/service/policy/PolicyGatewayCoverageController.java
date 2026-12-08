package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Policy > Hygiene: which enrolled ASA / FortiGate gateways are not in the policy counts, and why (read-only). */
@RestController
public final class PolicyGatewayCoverageController {
    private final PolicyGatewayCoverageService coverage;

    public PolicyGatewayCoverageController(PolicyGatewayCoverageService coverage) { this.coverage = coverage; }

    /**
     * Per vendor the four coverage counts and the (capped) gateways with a closed reason word, from the last list build. A
     * vendor whose list has not run is {@code NOT_READ_YET}, never zero; an unreadable answer is a 503, never an empty list.
     */
    @GetMapping("/api/v2/policy/local-gateways/coverage")
    public ResponseEntity<?> localGatewayCoverage() {
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(coverage.view());
        } catch (RuntimeException unavailable) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                .body(Map.of("error", HttpStatus.SERVICE_UNAVAILABLE.name()));
        }
    }
}
