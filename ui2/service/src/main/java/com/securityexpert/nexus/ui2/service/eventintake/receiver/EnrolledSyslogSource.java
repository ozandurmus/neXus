package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;

import java.net.InetAddress;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * One source enrolled by a {@code security_admin} for the direct syslog feed
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2, control 1).
 *
 * <p>The source id is opaque (never an address). Only {@link Vendor#CHECK_POINT} may be enrolled for
 * this feed. The source address is the only join key with the wire; it and the optional domain
 * label are masked for {@code aiview} ({@link DirectSyslogSourceView}) and never appear in
 * {@link #toString()}.</p>
 */
public record EnrolledSyslogSource(String sourceId, Vendor vendor, InetAddress sourceAddress, String domainLabel) {

    public static final int MAX_DOMAIN_LABEL_LENGTH = 128;

    /** Opaque id: letters, digits and {@code . _ : -}, not an IPv4 literal. */
    private static final Pattern SOURCE_ID = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$");
    private static final Pattern IPV4_LITERAL = Pattern.compile("^[0-9]{1,3}([.][0-9]{1,3}){3}$");

    public EnrolledSyslogSource {
        if (sourceId == null || !SOURCE_ID.matcher(sourceId).matches() || IPV4_LITERAL.matcher(sourceId).matches()) {
            throw new IllegalArgumentException("sourceId must be an opaque id, never an address");
        }
        if (vendor != Vendor.CHECK_POINT) {
            throw new IllegalArgumentException("only CHECK_POINT sources are enrolled for the direct syslog feed");
        }
        Objects.requireNonNull(sourceAddress, "sourceAddress");
        if (sourceAddress.isAnyLocalAddress() || sourceAddress.isMulticastAddress()) {
            throw new IllegalArgumentException("sourceAddress must be one unicast sender address");
        }
        if (domainLabel != null) {
            domainLabel = domainLabel.strip();
            if (domainLabel.isEmpty()) {
                domainLabel = null;
            } else if (domainLabel.length() > MAX_DOMAIN_LABEL_LENGTH) {
                throw new IllegalArgumentException("domainLabel is longer than 128 characters");
            }
        }
    }

    @Override
    public String toString() {
        return "EnrolledSyslogSource[sourceId=" + sourceId + ", vendor=" + vendor + "]";
    }
}
