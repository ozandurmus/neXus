package com.securityexpert.nexus.ui2.persistence.device;

import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * How many stored Palo Alto endpoints still name an explicit plain {@code http://} scheme (Mythos M-07, PO 2026-12-15).
 * A count only: the addresses are never read out. Nothing is rewritten; the figure feeds one start-up warning.
 */
public final class PlainHttpPaloAltoEndpointCount {
    private final TransactionBoundary transactions;

    public PlainHttpPaloAltoEndpointCount(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    public int count() {
        Integer n = transactions.inTransaction(dsl -> dsl.fetchOne(
                "select count(*) from endpoints e join devices d on d.device_id = e.device_id "
                        + "where d.vendor_hint = 'palo_alto' and lower(ltrim(e.address_ref)) like 'http://%'")
                .get(0, Integer.class));
        return n == null ? 0 : n;
    }
}
