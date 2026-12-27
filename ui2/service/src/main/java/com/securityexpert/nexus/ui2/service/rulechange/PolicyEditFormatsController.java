package com.securityexpert.nexus.ui2.service.rulechange;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rulechange.PolicyEditFormatSettingsRepository;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatChecks;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;

/**
 * The settings page "Policy editing formats" (PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE, amendment "settings
 * page for formats and labels"). It stores settings only: no manager is contacted and no command is approved. The route
 * gate holds the roles; the masked persona has none of these routes. What was typed is stored as typed or not at all.
 */
@RestController
public final class PolicyEditFormatsController {

    static final String PATH = "/api/v2/rule-change-settings/policy-editing-formats";

    private final PolicyEditFormatSettingsRepository repository;
    private final Function<String, String> actorName;

    @Autowired
    public PolicyEditFormatsController(TransactionBoundary transactions,
            ObjectProvider<LocalIdentityResolver> identities) {
        this(new PolicyEditFormatSettingsRepository(transactions), fingerprint -> {
            LocalIdentityResolver resolver = identities.getIfAvailable();
            return resolver == null ? fingerprint
                    : resolver.resolve(fingerprint).map(record -> record.localIdentityName()).orElse(fingerprint);
        });
    }

    PolicyEditFormatsController(PolicyEditFormatSettingsRepository repository, Function<String, String> actorName) {
        this.repository = repository;
        this.actorName = actorName;
    }

    public record Names(@JsonProperty("host") String host, @JsonProperty("network") String network,
            @JsonProperty("service") String service, @JsonProperty("port_range") String portRange,
            @JsonProperty("address_range") String addressRange, @JsonProperty("rule_name") String ruleName) {
    }

    public record Entry(@JsonProperty("kind") String kind, @JsonProperty("text") String text) {
    }

    /** {@code revision} is the one the values were read at; 0 when nothing was stored. */
    public record FormatsRequest(@JsonProperty("formats") Names formats, @JsonProperty("label_text") String labelText,
            @JsonProperty("passed_over") List<Entry> passedOver,
            @JsonProperty("not_existing_access") List<Entry> notExistingAccess,
            @JsonProperty("revision") Integer revision, @JsonProperty("reason") String reason) {
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> read() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(current());
    }

    /** Examples, errors and warnings for values that are not saved. */
    @PostMapping(PATH + "/examples")
    public ResponseEntity<Map<String, Object>> examples(@RequestBody FormatsRequest body) {
        EditFormats typed = typed(body);
        if (typed == null) {
            return invalid("VALUES_REQUIRED");
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        putChecked(answer, typed);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer);
    }

    @PutMapping(PATH)
    public ResponseEntity<Map<String, Object>> write(@RequestBody FormatsRequest body, HttpServletRequest request) {
        EditFormats typed = typed(body);
        if (typed == null || body.revision() == null || body.revision() < 0) {
            return invalid("VALUES_REQUIRED");
        }
        String reason = body.reason() == null ? "" : body.reason().strip();
        if (reason.isEmpty()) {
            return invalid("REASON_REQUIRED");
        }
        if (reason.length() > RuleChangeSettingsController.MAX_REASON) {
            return invalid("REASON_TOO_LONG");
        }
        var checked = FormatChecks.check(typed);
        if (!checked.ok()) {
            Map<String, Object> refused = new LinkedHashMap<>();
            refused.put("error", "FORMAT_REFUSED");
            refused.put("errors", problems(checked.errors()));
            return ResponseEntity.status(422).body(refused);
        }
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (!repository.save(typed, body.revision(), reason, actor)) {
            return ResponseEntity.status(409).body(Map.of("error", "CHANGED_MEANWHILE"));
        }
        return read();
    }

    private Map<String, Object> current() {
        var stored = repository.current();
        EditFormats effective = stored.map(PolicyEditFormatSettingsRepository.Stored::formats)
                .orElse(EditFormats.DEFAULTS);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("revision", stored.map(PolicyEditFormatSettingsRepository.Stored::revision).orElse(0));
        body.put("changed_by", stored.map(s -> actorName.apply(s.changedBy())).orElse(null));
        body.put("changed_at", stored.map(s -> s.changedAt() == null ? null : s.changedAt().toString()).orElse(null));
        body.put("reason", stored.map(PolicyEditFormatSettingsRepository.Stored::reason).orElse(null));
        body.put("settings", view(effective));
        body.put("defaults", view(EditFormats.DEFAULTS));
        putChecked(body, effective);
        return body;
    }

    private static void putChecked(Map<String, Object> body, EditFormats formats) {
        var checked = FormatChecks.check(formats);
        body.put("examples", FormatChecks.examples(formats.names()));
        body.put("errors", problems(checked.errors()));
        body.put("warnings", problems(checked.warnings()));
    }

    private static List<Map<String, Object>> problems(List<FormatChecks.Problem> problems) {
        return problems.stream().map(p -> Map.<String, Object>of("field", p.field(), "code", p.code(),
                "message", p.message())).toList();
    }

    private static Map<String, Object> view(EditFormats formats) {
        NameFormats names = formats.names();
        Map<String, Object> texts = new LinkedHashMap<>();
        texts.put("host", names.host());
        texts.put("network", names.network());
        texts.put("service", names.service());
        texts.put("port_range", names.portRange());
        texts.put("address_range", names.addressRange());
        texts.put("rule_name", names.ruleName());
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("formats", texts);
        view.put("label_text", formats.labelText());
        view.put("passed_over", entries(formats.passedOver()));
        view.put("not_existing_access", entries(formats.notExistingAccess()));
        return view;
    }

    private static List<Map<String, Object>> entries(List<EditFormats.LabelEntry> entries) {
        return entries.stream().map(e -> Map.<String, Object>of("kind", e.kind().name(), "text", e.text())).toList();
    }

    /** The typed values, unchanged; null when one is missing or a kind is not known. */
    private static EditFormats typed(FormatsRequest body) {
        Names n = body.formats();
        if (n == null || n.host() == null || n.network() == null || n.service() == null || n.portRange() == null
                || n.addressRange() == null || n.ruleName() == null || body.labelText() == null) {
            return null;
        }
        var passedOver = labels(body.passedOver());
        var notExisting = labels(body.notExistingAccess());
        if (passedOver == null || notExisting == null) {
            return null;
        }
        return new EditFormats(new NameFormats(n.host(), n.network(), n.service(), n.portRange(), n.addressRange(),
                n.ruleName()), body.labelText(), passedOver, notExisting);
    }

    private static List<EditFormats.LabelEntry> labels(List<Entry> entries) {
        if (entries == null) {
            return null;
        }
        var result = new java.util.ArrayList<EditFormats.LabelEntry>();
        for (Entry entry : entries) {
            if (entry == null || entry.text() == null) {
                return null;
            }
            var kind = java.util.Arrays.stream(EditFormats.Kind.values())
                    .filter(k -> k.name().equals(entry.kind())).findFirst();
            if (kind.isEmpty()) {
                return null;
            }
            result.add(new EditFormats.LabelEntry(kind.get(), entry.text()));
        }
        return result;
    }

    private static ResponseEntity<Map<String, Object>> invalid(String reason) {
        return ResponseEntity.status(422).body(Map.of("error", "VALIDATION_FAILED", "reason_code", reason));
    }
}
