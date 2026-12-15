package com.securityexpert.nexus.ui2.service.boot;

import java.util.function.IntSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * M-07 (PO 2026-12-15): saving a Palo Alto address that names plain {@code http://} is now refused, but endpoints stored
 * earlier are not rewritten silently. This logs one warning with the count (never an address) so the operator can correct them.
 */
public final class PlainHttpEndpointStartupWarning {
    private static final Logger LOG = Logger.getLogger(PlainHttpEndpointStartupWarning.class.getName());

    private PlainHttpEndpointStartupWarning() {}

    /** @return the count that was found, or -1 when it could not be read (start-up continues either way) */
    public static int warnIfAny(IntSupplier count) {
        try {
            int n = count.getAsInt();
            if (n > 0) {
                LOG.log(Level.WARNING, "[PAN_ENDPOINT_PLAIN_HTTP] {0} stored Palo Alto endpoint(s) name plain http://; "
                        + "their calls are refused until the address is saved again with https:// or a bare host", n);
            }
            return n;
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[PAN_ENDPOINT_PLAIN_HTTP] the count of plain http endpoints could not be read: "
                    + e.getClass().getSimpleName());
            return -1;
        }
    }
}
