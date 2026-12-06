package com.securityexpert.nexus.ui2.service.policy;

import java.util.Optional;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The ledger rule key of a stored rule (amendment section 7.1): an opaque key built with {@link PolicySnapshot#ref} from the
 * vendor's stable identity, never parsed, trimmed or case-folded. Whoever writes ledger rows for a scope must obtain the key
 * here, so that coverage rows and usage rows of one rule share one key.
 *
 * <ul>
 *   <li>Check Point: {@code ref("cp", policyId, ruleUid)}. Section 7.1 lists the layer uid as well, but the stored snapshot
 *       does not carry it (a section id is a hash of the layer, section and parent identities, and moves with the rule
 *       between sections), and a rule uid is unique inside its management domain; the key therefore uses the rule uid alone,
 *       which also keeps it stable across a move between sections. A rule with no uid has no key.</li>
 *   <li>Palo Alto: {@code ref("pan", policyId, ruleUuid)}; without a uuid the name fallback
 *       {@code ref("pan-name", policyId, rulebase source, rule name)}, flagged by {@link #identityFallback}.</li>
 *   <li>FortiGate: {@code ref("fgt", ruleId, uuid)} where the stored rule id is already {@code ref(device, vdom, policyid)};
 *       the same policy id under another uuid is a new rule (the uuid is a guard). A rule with no uuid has no key.</li>
 *   <li>Cisco ASA: out of the ledger in phase 1 (D10, Q3a): no key.</li>
 * </ul>
 * An empty result means "not in the ledger"; the caller writes no coverage row for such a rule.
 */
public final class RouRuleKeys {
    private RouRuleKeys() {}

    public static Optional<String> of(PolicySnapshot snapshot, Section section, Rule rule) {
        String vendor = snapshot.metadata().vendor();
        String policyId = snapshot.metadata().id();
        String uuid = rule.uuid() == null || rule.uuid().isBlank() ? "" : rule.uuid(); // a blank uid is no uid; a present one is used verbatim
        if (policyId == null) return Optional.empty();
        return switch (vendor == null ? "" : vendor) {
            case "CP" -> uuid.isEmpty() ? Optional.empty() : Optional.of(PolicySnapshot.ref("cp", policyId, uuid));
            case "PAN" -> {
                if (!uuid.isEmpty()) yield Optional.of(PolicySnapshot.ref("pan", policyId, uuid));
                if (rule.name() == null || rule.name().isBlank() || section.source() == null) yield Optional.empty();
                yield Optional.of(PolicySnapshot.ref("pan-name", policyId, section.source(), rule.name()));
            }
            case "FGT" -> uuid.isEmpty() || rule.id() == null ? Optional.empty() : Optional.of(PolicySnapshot.ref("fgt", rule.id(), uuid));
            default -> Optional.empty();
        };
    }

    /** True when the key is a name fallback (a rename is then a new rule, section 7.1). */
    public static boolean identityFallback(PolicySnapshot snapshot, Rule rule) {
        return "PAN".equals(snapshot.metadata().vendor()) && (rule.uuid() == null || rule.uuid().isBlank());
    }
}
