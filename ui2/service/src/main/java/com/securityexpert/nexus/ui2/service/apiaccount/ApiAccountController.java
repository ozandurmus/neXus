package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Administration of the read-only API accounts and their keys. {@code security_admin} only, for reading too; aiview is refused
 * whatever its role tokens say. No answer may be kept by a browser or proxy.
 */
@RestController
public final class ApiAccountController {

    static final String ACCOUNTS = "/api/v2/api-accounts";
    /** A key id is unique by itself, and the route gate matches one wildcard segment only. */
    static final String KEYS = "/api/v2/api-account-keys";
    static final String ACCESS = "/api/v2/api-access";
    static final String USAGE = "/api/v2/api-account-usage";

    /** {@code revision} counts for a change only; {@code features} left out of a change stays as it is. */
    public record AccountRequest(@JsonProperty("display_name") String displayName, @JsonProperty("purpose") String purpose,
            @JsonProperty("responsible_person") String responsiblePerson, @JsonProperty("names") String names,
            @JsonProperty("allowed_addresses") List<String> allowedAddresses,
            @JsonProperty("features") List<String> features,
            @JsonProperty("requests_per_minute") Integer requestsPerMinute,
            @JsonProperty("device_lists_per_minute") Integer deviceListsPerMinute,
            @JsonProperty("parallel_requests") Integer parallelRequests, @JsonProperty("revision") Integer revision,
            @JsonProperty("reason") String reason) {

        ApiAccountService.Entry entry() {
            return new ApiAccountService.Entry(displayName, purpose, responsiblePerson, names, allowedAddresses, features,
                    requestsPerMinute, deviceListsPerMinute, parallelRequests);
        }

        @Override
        public String toString() {
            return "AccountRequest[redacted]";
        }
    }

    public record SwitchRequest(@JsonProperty("enabled") Boolean enabled, @JsonProperty("reason") String reason) {
        @Override
        public String toString() {
            return "SwitchRequest[redacted]";
        }
    }

    public record AccessRequest(@JsonProperty("enabled") Boolean enabled,
            @JsonProperty("key_validity_days") Integer keyValidityDays,
            @JsonProperty("usage_retention_days") Integer usageRetentionDays, @JsonProperty("reason") String reason) {
        @Override
        public String toString() {
            return "AccessRequest[redacted]";
        }
    }

    public record ReasonRequest(@JsonProperty("reason") String reason) {
        @Override
        public String toString() {
            return "ReasonRequest[redacted]";
        }
    }

    private final ApiAccountService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public ApiAccountController(ApiAccountService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping(ACCOUNTS)
    public ResponseEntity<Map<String, Object>> accounts(HttpServletRequest request) {
        return permitted(request, ActionRegistry.API_ACCOUNT_READ, actor -> service.view());
    }

    /** The record of every request, by the right that reads the audit log: addresses and search text the callers sent. */
    @GetMapping(USAGE)
    public ResponseEntity<Map<String, Object>> usage(@RequestParam(name = "account_id", required = false) String accountId,
            @RequestParam(name = "before", required = false) String before,
            @RequestParam(name = "before_id", required = false) Long beforeId, HttpServletRequest request) {
        return permitted(request, ActionRegistry.AUDIT_LOG_READ, actor -> service.usage(accountId, before, beforeId));
    }

    @PostMapping(ACCOUNTS)
    public ResponseEntity<Map<String, Object>> create(@RequestBody AccountRequest body, HttpServletRequest request) {
        return write(request, actor -> service.create(actor, body.entry(), body.reason()));
    }

    @PutMapping(ACCOUNTS + "/{accountId}")
    public ResponseEntity<Map<String, Object>> change(@PathVariable("accountId") String accountId,
            @RequestBody AccountRequest body, HttpServletRequest request) {
        return write(request, actor -> service.change(actor, accountId, body.entry(), body.revision(), body.reason()));
    }

    @PostMapping(ACCOUNTS + "/{accountId}/switch")
    public ResponseEntity<Map<String, Object>> switchAccount(@PathVariable("accountId") String accountId,
            @RequestBody SwitchRequest body, HttpServletRequest request) {
        return write(request, actor -> service.switchAccount(actor, accountId, body.enabled(), body.reason()));
    }

    @PostMapping(ACCOUNTS + "/{accountId}/keys")
    public ResponseEntity<Map<String, Object>> rotate(@PathVariable("accountId") String accountId,
            @RequestBody ReasonRequest body, HttpServletRequest request) {
        return write(request, actor -> service.rotate(actor, accountId, body.reason()));
    }

    @PostMapping(KEYS + "/{keyId}/revoke")
    public ResponseEntity<Map<String, Object>> revokeKey(@PathVariable("keyId") String keyId,
            @RequestBody ReasonRequest body, HttpServletRequest request) {
        return write(request, actor -> service.revokeKey(actor, keyId, body.reason()));
    }

    @PostMapping(ACCOUNTS + "/{accountId}/revoke")
    public ResponseEntity<Map<String, Object>> revokeAccount(@PathVariable("accountId") String accountId,
            @RequestBody ReasonRequest body, HttpServletRequest request) {
        return write(request, actor -> service.revokeAccount(actor, accountId, body.reason()));
    }

    @PutMapping(ACCESS)
    public ResponseEntity<Map<String, Object>> saveAccess(@RequestBody AccessRequest body, HttpServletRequest request) {
        return write(request, actor -> service.saveAccess(actor, body.enabled(), body.keyValidityDays(),
                body.usageRetentionDays(), body.reason()));
    }

    @PostMapping(ACCESS + "/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAll(@RequestBody ReasonRequest body, HttpServletRequest request) {
        return write(request, actor -> service.revokeAll(actor, body.reason()));
    }

    private ResponseEntity<Map<String, Object>> write(HttpServletRequest request, Function<String, Map<String, Object>> work) {
        return permitted(request, ActionRegistry.API_ACCOUNT_WRITE, work);
    }

    private ResponseEntity<Map<String, Object>> permitted(HttpServletRequest request, String actionId,
            Function<String, Map<String, Object>> work) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                || !rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now())
                        .outcome().proceeds()) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this."));
        }
        try {
            return answer(200, work.apply(actor));
        } catch (ApiAccountService.Refusal refusal) {
            return answer(refusal.status(), Map.of("error", refusal.code(), "message", refusal.getMessage()));
        }
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
