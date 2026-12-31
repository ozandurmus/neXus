package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.YearMonth;
import java.util.*;
import java.util.function.Function;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

/** Reports: monthly risky rules (read-only, the stored month tables only). Same audience and masking as a policy's risky rules. */
@RestController
public final class PolicyRiskyMonthController {
    /** The most {@code policyId} values of one export. */
    static final int MAX_POLICIES = 200;

    private final PolicyRiskyMonthReader reader;
    private final PolicyBulkhead heavy;
    private final TopologyNamePseudonymizer names;
    private final Clock clock;

    @Autowired
    public PolicyRiskyMonthController(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names, PolicyBulkhead heavy) {
        this(new PolicyRiskyMonthReader(new PolicyRiskyMonthRepository(transactions), mapper), names, heavy, Clock.systemUTC());
    }

    PolicyRiskyMonthController(PolicyRiskyMonthReader reader, TopologyNamePseudonymizer names, PolicyBulkhead heavy, Clock clock) {
        this.reader = reader;
        this.names = names;
        this.heavy = heavy;
        this.clock = clock;
    }

    @GetMapping("/api/v2/policy/risky-months")
    public ResponseEntity<?> months(@RequestParam(defaultValue = "") String month) {
        if (!validMonth(month)) return error(HttpStatus.BAD_REQUEST);
        var current = PolicyRiskyMonthWriter.monthOf(clock.instant());
        var shown = reader.month(parse(month));
        if (shown == null) return ok(new PolicyResponse(PolicyRiskyMonthReader.nothingStored()));
        return ok(new PolicyResponse(reader.overview(shown, shown.equals(current), List.of())));
    }

    @GetMapping("/api/v2/policy/risky-months/rules")
    public ResponseEntity<?> rules(@RequestParam(defaultValue = "") String month, @RequestParam(defaultValue = "") String policyId) {
        if (!validMonth(month) || !validId(policyId)) return error(HttpStatus.BAD_REQUEST);
        if (!reader.stored(List.of(policyId))) return error(HttpStatus.NOT_FOUND);
        var shown = reader.month(parse(month));
        if (shown == null) shown = PolicyRiskyMonthWriter.monthOf(clock.instant());
        return ok(new PolicyResponse(reader.rules(shown, policyId)));
    }

    /** Sheet 1 the policy table, sheet 2 the rules; {@code policyId} none to 200 times. Masked here for AIView: the body is a file. */
    @GetMapping("/api/v2/policy/risky-months.xlsx")
    public ResponseEntity<?> xlsx(@RequestParam(defaultValue = "") String month,
            @RequestParam(name = "policyId", required = false) List<String> policyIds, HttpServletRequest request) {
        Set<String> chosen = new LinkedHashSet<>(policyIds == null ? List.of() : policyIds);
        if (!validMonth(month) || policyIds != null && policyIds.size() > MAX_POLICIES || !chosen.stream().allMatch(PolicyRiskyMonthController::validId))
            return error(HttpStatus.BAD_REQUEST);
        if (!chosen.isEmpty() && !reader.stored(chosen)) return error(HttpStatus.NOT_FOUND);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> {
            var current = PolicyRiskyMonthWriter.monthOf(clock.instant());
            var stored = reader.month(parse(month));
            var shown = stored == null ? current : stored;
            Function<Map<String, Object>, Map<?, ?>> project = body -> masked ? PolicyRiskyMonthPrivacy.mask(body, names) : body;
            byte[] file = PolicyRiskyMonthXlsx.workbook(project.apply(reader.overview(shown, shown.equals(current), chosen)),
                id -> project.apply(reader.rules(shown, id)), chosen.isEmpty(), PolicyRiskyMonthXlsx.RULE_ROW_LIMIT);
            return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=monthly-risky-rules-" + shown + ".xlsx")
                .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(file);
        });
    }

    private static boolean validMonth(String month) { return month.isEmpty() || month.matches("20[0-9]{2}-(0[1-9]|1[0-2])"); }
    private static YearMonth parse(String month) { return month.isEmpty() ? null : YearMonth.parse(month); }
    private static boolean validId(String id) {
        return id != null && !id.isBlank() && id.length() <= 512 && id.chars().noneMatch(Character::isISOControl);
    }
    private static ResponseEntity<?> ok(Object body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body); }
    private static ResponseEntity<?> error(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name()));
    }
}
