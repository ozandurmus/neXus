package com.securityexpert.nexus.ui2.platform.rulechange;

/**
 * The switch of the Panorama job that writes new rules (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md
 * sections 5.2 and 5.3). The real run is on since {@code PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON}: it still needs a
 * finished rehearsal of the same order and a person's approval, and it never pushes. Set to false, the service refuses to
 * make or approve a real run, the change program sends nothing for one, and the rehearsal stays as it is.
 */
public final class PanRuleWriting {

    public static final boolean REAL_RUN_SWITCHED_ON = true;

    public static final String REAL_RUN_OFF_CODE = "PAN_REAL_RUN_OFF";
    public static final String REAL_RUN_OFF_WORDS =
            "Writing to Palo Alto is switched off; only the rehearsal, which commits nothing, can be started.";

    private PanRuleWriting() {
    }
}
