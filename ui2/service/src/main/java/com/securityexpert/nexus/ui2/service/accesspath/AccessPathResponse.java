package com.securityexpert.nexus.ui2.service.accesspath;

/**
 * An access path answer that projected itself: with {@code masked} true every address, firewall, hop, rule, object and query
 * name is a pseudonym. The masking advice passes it through and refuses an unmasked one for aiview.
 */
public record AccessPathResponse(Object body, boolean masked) {
}
