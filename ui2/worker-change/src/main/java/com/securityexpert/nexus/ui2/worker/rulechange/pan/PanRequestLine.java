package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Locale;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The Panorama lines of contract section 7 as gate identities: a line is sent only while the gate registry holds exactly
 * one signed-off row under {@link #gateId()} with the line's class. No such row is shipped until the Product Owner approves
 * the line.
 */
public enum PanRequestLine {
    P1(false),
    P2(false),
    P3(false),
    P4(true),
    P5(true),
    P6(true),
    P7(true),
    P8(true),
    P9(true);

    private final boolean write;

    PanRequestLine(boolean write) {
        this.write = write;
    }

    public ActionClass actionClass() {
        return write ? ActionClass.CLASS_3_CONFIGURATION_WRITE : ActionClass.CLASS_0_READ;
    }

    public String gateId() {
        return "rule_change_" + name().toLowerCase(Locale.ROOT);
    }

    public CanonicalCommandKey gateKey() {
        return new CanonicalCommandKey("palo_alto", "panorama", "not_applicable", "PAN_XML_API", gateId());
    }
}
