package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

/**
 * The source reach screen's answer, projected by the computation itself (the pseudonyms of the SRC-01 report), so the
 * response advice must not mask it again; {@code masked} says which projection the body holds.
 */
public record SourceReachResponse(Map<String, Object> body, boolean masked) {
}
