package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * The pre-change what-if check of one planned rule (Policy Insights cleanup workflows step 5, design section 12.4 Flow 10, Q32).
 * One route, {@code POLICY_READ} like every Insights read (aiview included, through {@link PolicyPrivacy}): the candidate rule and its
 * position are in the body, the stored snapshot is read, nothing is stored, no device is contacted and no command exists. The answer is
 * JSON, or, when the body says {@code "format": "csv"}, the POL-01 what-if proof as a CSV file. A malformed body is a 400 with a closed
 * code and a fixed sentence, never the input; policy-ground input (an any/any/any accept) is assessed and warned about, never refused.
 */
@RestController
public final class PolicyWhatIfController {
    private final PolicyQueryService policies;
    private final PolicyBulkhead heavy;
    private final ObjectProvider<ZoneMatrixService> zoneMatrix;

    public PolicyWhatIfController(PolicyQueryService policies, PolicyBulkhead heavy, ObjectProvider<ZoneMatrixService> zoneMatrix) {
        this.policies = policies;
        this.heavy = heavy;
        this.zoneMatrix = zoneMatrix;
    }

    @PostMapping("/api/v2/policy/policies/{id}/what-if")
    public ResponseEntity<?> whatIf(@PathVariable String id, @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (id == null || id.isBlank() || id.length() > 200 || id.chars().anyMatch(Character::isISOControl)) return error(HttpStatus.BAD_REQUEST, "WHAT_IF_REQUEST_INVALID", "The policy id is not valid.");
        boolean csv = body != null && "csv".equals(body.get("format"));
        if (body != null && body.containsKey("format") && !csv && !"json".equals(body.get("format")))
            return error(HttpStatus.BAD_REQUEST, "WHAT_IF_REQUEST_INVALID", "The format is json or csv.");
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        ZoneMatrixService matrix = zoneMatrix.getIfAvailable();
        PolicyWhatIf.ZoneCheck zone = matrix == null ? null : matrix::whatIfCheck;
        return heavy.run(() -> {
            var snapshot = policies.find(id);
            if (snapshot.isEmpty()) return error(HttpStatus.NOT_FOUND, "POLICY_NOT_FOUND", "No stored policy snapshot has this id.");
            try {
                if (csv) {
                    byte[] file = policies.whatIfCsv(snapshot.get(), body, zone, masked);
                    return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=pol-01-what-if.csv")
                        .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8")).body(file);
                }
                return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(policies.whatIf(snapshot.get(), body, zone, masked));
            } catch (PolicyWhatIf.Invalid invalid) {
                return error(HttpStatus.BAD_REQUEST, invalid.code(), invalid.getMessage());
            }
        });
    }

    private static ResponseEntity<?> error(HttpStatus status, String code, String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", code);
        out.put("error", status.name());
        out.put("message", message);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(out);
    }
}
