package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

/**
 * The self-projected body of the Policy Change Investigation run route (contract section 8, FROZEN 2026-12-16). The service
 * builds it raw for security_admin or through {@link PolicyChangeInvestigationPrivacy} for aiview; the privacy response advice
 * passes it through and refuses an unmasked body for aiview, and never re-masks it (administrator names are shown to aiview by
 * PO decision PCI-Q2, addresses and device identities are already masked).
 */
public record PolicyChangeInvestigationResponse(Map<String, Object> body, boolean masked) {}
