package com.securityexpert.nexus.ui2.worker.inventory.f5;

import java.util.List;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/**
 * What S2 and S3 prove about the other rows (contract 5 and 7). An address without a {@code %} suffix is in the partition's
 * default route domain, so the domain of a row is known only with exactly one partition and exactly one route domain.
 *
 * @param routeDomain      the domain of an address written without a suffix
 * @param negativesTrusted true only when S2 returned one partition; otherwise "not found" is not "absent"
 */
public record F5Scope(NitroValue<Integer> routeDomain, boolean negativesTrusted) {

    public static F5Scope of(F5Read<Integer> partitions, F5Read<List<F5SystemParsers.RouteDomain>> routeDomains) {
        boolean onePartition = partitions.read() && partitions.value() == 1;
        NitroValue<Integer> domain;
        if (!partitions.read()) domain = NitroValue.unknown(Unknown.NOT_READ);
        else if (!onePartition) domain = NitroValue.unknown(Unknown.AMBIGUOUS);
        else if (!routeDomains.read()) domain = NitroValue.unknown(Unknown.NOT_READ);
        else if (routeDomains.value().size() != 1) domain = NitroValue.unknown(Unknown.AMBIGUOUS);
        else domain = routeDomains.value().get(0).id();
        return new F5Scope(domain, onePartition);
    }
}
