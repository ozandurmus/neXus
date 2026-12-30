package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/**
 * "Rule activity": the rules found by comment text or UID. Never for the replay viewer: the text is searched unmasked.
 * A repeated {@code installed=<policyId>|<instant>} gives the install time a person typed for a policy.
 */
@RestController
public final class PolicyRuleActivityController {

    static final String PATH = "/api/v2/policy/rule-activity";
    private static final int MIN_TEXT = 2, MAX_TEXT = 100, MAX_INSTALLED = 50;

    private final PolicyRuleActivityService service;

    public PolicyRuleActivityController(PolicyRuleActivityService service) {
        this.service = service;
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> search(@RequestParam(required = false) String text,
            HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return answer(403, Map.of("error", "ADMIN_REQUIRED", "message", "Your role may not search rule comments."));
        }
        String wanted = text == null ? "" : text.trim();
        if (wanted.length() < MIN_TEXT || wanted.length() > MAX_TEXT || wanted.indexOf('\0') >= 0) {
            return answer(400, Map.of("error", "TEXT_LENGTH", "message", "Type 2 to 100 characters."));
        }
        // Read from the request: a bound list would also split one value at its commas.
        String[] installed = request.getParameterValues("installed");
        if (installed != null && installed.length > MAX_INSTALLED) {
            return refused("INSTALLED_TOO_MANY", "Type install times for at most 50 policies.");
        }
        Map<String, Instant> typed = new HashMap<>();
        Instant now = Instant.now();
        for (String value : installed == null ? new String[0] : installed) {
            int bar = value.lastIndexOf('|');
            Instant at;
            try {
                at = bar > 0 ? Instant.parse(value.substring(bar + 1)) : null;
            } catch (DateTimeParseException unreadable) {
                at = null;
            }
            if (at == null) return refused("INSTALLED_INVALID", "A typed install time is not a policy and a date and time.");
            if (at.isAfter(now)) return refused("INSTALLED_IN_FUTURE", "A typed install time is in the future.");
            if (typed.put(value.substring(0, bar), at) != null) {
                return refused("INSTALLED_DUPLICATE", "One policy has two typed install times.");
            }
        }
        return answer(200, service.search(wanted, typed));
    }

    private static ResponseEntity<Map<String, Object>> refused(String error, String message) {
        return answer(400, Map.of("error", error, "message", message));
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
