package com.securityexpert.nexus.ui2.platform.rulechange;

/**
 * The switch of the Panorama job that writes new rules (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md
 * sections 5.2 and 5.3). Only the rehearsal, which never commits, can be started. The real run is built and stays off: the
 * service refuses to make or approve one, and the change program sends nothing for one. Turning it on is a change of this
 * line, after the Product Owner's word.
 */
public final class PanRuleWriting {

    public static final boolean REAL_RUN_SWITCHED_ON = false;

    public static final String REAL_RUN_OFF_CODE = "PAN_REAL_RUN_OFF";
    public static final String REAL_RUN_OFF_WORDS =
            "Writing to Palo Alto is not switched on yet; only the rehearsal, which commits nothing, can be started.";

    private PanRuleWriting() {
    }
}
