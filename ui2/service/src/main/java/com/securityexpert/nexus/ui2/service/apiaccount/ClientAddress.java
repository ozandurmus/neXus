package com.securityexpert.nexus.ui2.service.apiaccount;

import java.util.List;
import java.util.stream.Stream;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Where a request on the API port came from (contract section 4): the last element of {@code X-Forwarded-For} over all its
 * lines, the one our own proxy wrote, as {@link SentAddressValve} kept them. What stands before it, {@code Forwarded} and {@code X-Real-Ip} are ignored.
 *
 * @param text    the address, also when it is refused, so that the measurement of the entry point can read it; null when there
 *                is none
 * @param refusal null when the address can be compared with the list of an account
 */
record ClientAddress(String text, String refusal) {

    private static final List<AllowedNetwork> NEVER_A_CALLER =
            Stream.of("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "::/127", "fe80::/10").map(AllowedNetwork::read).toList();

    static ClientAddress of(HttpServletRequest request, List<AllowedNetwork> proxies) {
        if (!(request.getAttribute(SentAddressValve.ATTRIBUTE) instanceof List<?> lines) || lines.isEmpty()) {
            return new ClientAddress(null, "ADDRESS_MISSING");
        }
        String last = (String) lines.get(lines.size() - 1);
        String element = last.substring(last.lastIndexOf(',') + 1).strip();
        AllowedNetwork address = element.contains("/") ? null : AllowedNetwork.read(element);
        if (address == null) return new ClientAddress(null, "ADDRESS_UNREADABLE");
        boolean proxy = Stream.concat(NEVER_A_CALLER.stream(), proxies.stream()).anyMatch(one -> one.contains(address));
        return new ClientAddress(address.address(), proxy ? "ADDRESS_OF_A_PROXY" : null);
    }
}
