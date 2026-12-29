package com.securityexpert.nexus.ui2.worker.rulechange.pan;

/** The four object containers the rule writing request list reads, each with its line (Q2-Q5). */
public enum PanObjectKind {
    ADDRESS("address", PanRequestLine.Q2),
    ADDRESS_GROUP("address-group", PanRequestLine.Q3),
    SERVICE("service", PanRequestLine.Q4),
    SERVICE_GROUP("service-group", PanRequestLine.Q5);

    private final String node;
    private final PanRequestLine line;

    PanObjectKind(String node, PanRequestLine line) {
        this.node = node;
        this.line = line;
    }

    String node() {
        return node;
    }

    PanRequestLine line() {
        return line;
    }

    /** An address or address group, as opposed to a service or service group. */
    boolean address() {
        return this == ADDRESS || this == ADDRESS_GROUP;
    }
}
