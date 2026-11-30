package com.securityexpert.nexus.ui2.service.privacy;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The AIView view of the {@code detail} text of a stored administrator account (ADM-01, V287). The detail is a short
 * {@code key=value; key=value} string from a closed key set; the values of the keys that name a customer-defined object --
 * a remote authentication group ({@code remote_group}), an authentication profile ({@code auth_profile}), a Panorama access
 * domain ({@code access_domain}) and virtual domains ({@code vdoms}) -- become the same keyed pseudonyms every other masked
 * screen shows for such objects ({@code GRP-}, {@code VS-}); counts, flags, uid and shell stay as they are. Everything is then
 * passed through the free-text masker, so a known hostname or administrator name inside it is rewritten too.
 */
public final class AdminAccountDetailMasking {

    private static final Set<String> GROUP_KEYS = Set.of("remote_group", "auth_profile", "access_domain");

    private AdminAccountDetailMasking() {
    }

    public static String mask(TopologyNamePseudonymizer names, String detail) {
        if (detail == null || detail.isBlank() || "-".equals(detail)) return detail;
        List<String> parts = new ArrayList<>();
        for (String pair : detail.split(";\\s*")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                parts.add(names.maskText(pair));
                continue;
            }
            String key = pair.substring(0, eq).strip();
            String value = pair.substring(eq + 1);
            if (GROUP_KEYS.contains(key)) {
                parts.add(key + "=" + maskEach(value, v -> names.maskPolicyName("group", v)));
            } else if (key.equals("vdoms")) {
                parts.add(key + "=" + maskEach(value, v -> names.maskVirtualSystem(v, null)));
            } else {
                parts.add(key + "=" + names.maskText(value));
            }
        }
        return String.join("; ", parts);
    }

    private static String maskEach(String commaSeparated, java.util.function.UnaryOperator<String> mask) {
        List<String> out = new ArrayList<>();
        for (String v : commaSeparated.split(",")) {
            if (!v.isBlank()) out.add(mask.apply(v.strip()));
        }
        return String.join(",", out);
    }
}
