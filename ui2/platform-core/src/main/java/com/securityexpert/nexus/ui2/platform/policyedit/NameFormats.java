package com.securityexpert.nexus.ui2.platform.policyedit;

/** The name formats as data; {@link #DEFAULTS} are those of the decision record of 2026-12-27. */
public record NameFormats(String host, String network, String service, String portRange, String addressRange,
        String ruleName) {

    public static final NameFormats DEFAULTS = new NameFormats(
            "H_{address}",
            "N_{network}s{mask}",
            "{protocol}{port}",
            "{protocol}{port}-{portEnd}",
            "R_{address}-{addressEnd}",
            "OCO-{ruleUidStart}-{n}");

    public NameFormats {
        Checks.present(host, "host");
        Checks.present(network, "network");
        Checks.present(service, "service");
        Checks.present(portRange, "portRange");
        Checks.present(addressRange, "addressRange");
        Checks.present(ruleName, "ruleName");
    }
}
