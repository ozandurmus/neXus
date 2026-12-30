package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/** "Rule activity": the rules whose comment contains a text. Never for the replay viewer: the text is searched unmasked. */
@RestController
public final class PolicyRuleActivityController {

    static final String PATH = "/api/v2/policy/rule-activity";
    private static final int MIN_TEXT = 2, MAX_TEXT = 100;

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
        return answer(200, service.search(wanted));
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
