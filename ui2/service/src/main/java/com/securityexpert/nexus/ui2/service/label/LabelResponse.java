package com.securityexpert.nexus.ui2.service.label;

/**
 * A label answer that projected itself: with {@code masked} true every device, cluster and policy name is a pseudonym and
 * no name part that led to a suggestion is in the body; a masked IPAM network row has no block, VLAN, description or
 * IPAM detail. The masking advice passes it through and refuses an unmasked one for aiview.
 */
public record LabelResponse(Object body, boolean masked) {
}
