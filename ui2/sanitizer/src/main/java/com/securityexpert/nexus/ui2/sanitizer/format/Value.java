package com.securityexpert.nexus.ui2.sanitizer.format;

/**
 * One unit of text a format hands to the rules: a log line, a cell, a JSON string value, an XML text node.
 * {@code hostContext}: under a host-like header or key; {@code serialContext}: under a serial-like header or key
 * ({@code SerialRule#isSerialKey}), so the whole value is a serial; {@code nameContext}: under a name-like header or
 * key ({@code HostHeaders#isNameHeader}), so the whole value is an organisation name.
 */
public record Value(String text, boolean hostContext, boolean serialContext, boolean nameContext) {

    public Value(String text, boolean hostContext, boolean serialContext) {
        this(text, hostContext, serialContext, false);
    }

    public Value(String text, boolean hostContext) {
        this(text, hostContext, false, false);
    }
}
