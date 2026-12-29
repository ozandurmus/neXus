package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.Locale;

import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The request lines of {@code RULE_CHANGE_JOBS_CONTRACT} 7 and of {@code RULE_CHANGE_JOBS_CONTRACT_V2} 3 (W1-W10, the
 * job that writes new rules on Check Point) and of {@code RULE_WRITING_PALO_ALTO_REQUESTS} (Q1-Q5, A1-A7, V1, V2, the job
 * that writes new rules on Panorama), as identifiers only. The request text lives in the two vendor
 * clients. A line runs only when the gate registry holds one signed-off row under {@link #gateId()} for it; the 16 rows of
 * the lines the Product Owner approved on 2026-12-26 are written by V469, those approved on 2026-12-27 by V474, those
 * approved on 2026-12-29 by V492, and P10 by V493.
 */
public enum RuleChangeRequestLine {
    P1(RuleChangeVendor.PALO_ALTO, false),
    P2(RuleChangeVendor.PALO_ALTO, false),
    P3(RuleChangeVendor.PALO_ALTO, false),
    P4(RuleChangeVendor.PALO_ALTO, true),
    P5(RuleChangeVendor.PALO_ALTO, true),
    P6(RuleChangeVendor.PALO_ALTO, true),
    P7(RuleChangeVendor.PALO_ALTO, true),
    P8(RuleChangeVendor.PALO_ALTO, true),
    P9(RuleChangeVendor.PALO_ALTO, true),
    /** The commit of everything to the manager; sent only on a person's decision, never part of an approval's lines. */
    P10(RuleChangeVendor.PALO_ALTO, true),
    C1(RuleChangeVendor.CHECK_POINT, false),
    C2(RuleChangeVendor.CHECK_POINT, false),
    C3(RuleChangeVendor.CHECK_POINT, true),
    C4(RuleChangeVendor.CHECK_POINT, true),
    C5(RuleChangeVendor.CHECK_POINT, true),
    C6(RuleChangeVendor.CHECK_POINT, true),
    C7(RuleChangeVendor.CHECK_POINT, true),
    W1(RuleChangeVendor.CHECK_POINT, false),
    W2(RuleChangeVendor.CHECK_POINT, false),
    W3(RuleChangeVendor.CHECK_POINT, true),
    W4(RuleChangeVendor.CHECK_POINT, true),
    W5(RuleChangeVendor.CHECK_POINT, true),
    W6(RuleChangeVendor.CHECK_POINT, true),
    W7(RuleChangeVendor.CHECK_POINT, true),
    W8(RuleChangeVendor.CHECK_POINT, true),
    W9(RuleChangeVendor.CHECK_POINT, true),
    W10(RuleChangeVendor.CHECK_POINT, false),
    Q1(RuleChangeVendor.PALO_ALTO, false),
    Q2(RuleChangeVendor.PALO_ALTO, false),
    Q3(RuleChangeVendor.PALO_ALTO, false),
    Q4(RuleChangeVendor.PALO_ALTO, false),
    Q5(RuleChangeVendor.PALO_ALTO, false),
    A1(RuleChangeVendor.PALO_ALTO, true),
    A2(RuleChangeVendor.PALO_ALTO, true),
    A3(RuleChangeVendor.PALO_ALTO, true),
    A4(RuleChangeVendor.PALO_ALTO, true),
    A5(RuleChangeVendor.PALO_ALTO, true),
    A6(RuleChangeVendor.PALO_ALTO, true),
    A7(RuleChangeVendor.PALO_ALTO, true),
    V1(RuleChangeVendor.PALO_ALTO, true),
    V2(RuleChangeVendor.PALO_ALTO, true);

    private final RuleChangeVendor vendor;
    private final boolean write;

    RuleChangeRequestLine(RuleChangeVendor vendor, boolean write) {
        this.vendor = vendor;
        this.write = write;
    }

    public RuleChangeVendor vendor() {
        return vendor;
    }

    public ActionClass actionClass() {
        return write ? ActionClass.CLASS_3_CONFIGURATION_WRITE : ActionClass.CLASS_0_READ;
    }

    public boolean isWrite() {
        return write;
    }

    /** Gate registry id and canonical command key of this line, e.g. {@code rule_change_p5}. */
    public String gateId() {
        return "rule_change_" + name().toLowerCase(Locale.ROOT);
    }

    public String platformRoleScope() {
        return vendor == RuleChangeVendor.PALO_ALTO ? "panorama" : "cp_management";
    }

    public String transportKind() {
        return vendor == RuleChangeVendor.PALO_ALTO ? "PAN_XML_API" : "CP_WEB_API";
    }

    public static final String SHELL_CONTEXT = "not_applicable";
}
