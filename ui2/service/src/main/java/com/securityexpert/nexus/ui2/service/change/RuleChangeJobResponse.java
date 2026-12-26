package com.securityexpert.nexus.ui2.service.change;

/**
 * A rule change job answer already projected for its caller ({@link RuleChangeJobView}); the advice writes {@code body} as
 * it is and refuses an unprojected body for the replay viewer.
 */
public record RuleChangeJobResponse(Object body, boolean masked) {
}
