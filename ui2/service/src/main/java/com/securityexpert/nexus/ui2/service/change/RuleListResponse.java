package com.securityexpert.nexus.ui2.service.change;

import java.util.Map;

/** A rule list answer already projected for its caller ({@link RuleListView}); the advice writes it as it is. */
public record RuleListResponse(Map<String, Object> body, boolean masked) {
}
