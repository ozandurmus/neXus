package com.securityexpert.nexus.ui2.policy;

/**
 * A stored device-group snapshot's reference to the inventory generation of one chain scope it was mapped with:
 * {@code depth} 0 is Shared, then each ancestor top-down, the group itself last (contract 3.1,
 * {@code pan_policy_snapshot_scope}).
 */
public record PanScopeLink(int depth, String scopeRef, String generation, String contentHash) {}
