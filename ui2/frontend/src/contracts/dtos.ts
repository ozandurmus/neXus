/**
 * Narrow shared cross-module DTO projections (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 4.5 and 8.2).
 * Pure data contracts with zero UI, auth, or runtime-module dependencies.
 */

/** A member's stored claim about its HA pair; `recorded_at` null = stored before the time was kept. */
export interface PairClaimDto { readonly recorded_at: string | null }

export interface TargetSummaryDto {
  readonly device_id: string;
  readonly display_name: string | null;
  readonly vendor_hint: string;
  readonly role?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly ha_peer_unconfirmed?: boolean;
  readonly backup_capable: boolean;
}

export interface EventTriggerSummaryDto {
  readonly enabled: boolean;
  readonly halted: boolean;
  readonly active_sources_count: number;
}

export interface JobFamilySummaryDto {
  readonly job_id: string;
  readonly job_type: string;
  readonly state: string;
  readonly submitted_at: string;
  readonly target_device_id?: string | null;
  readonly has_transcript: boolean;
}

export interface JobWindowStatus {
  open: boolean;
  server_time: string;
  window_end: string;
  next_window_start: string;
  /** PO 2026-10-20: every day, Europe/Istanbul; inside them an administrator confirms a manual device job. */
  business_hours?: { start: string; end: string; inside: boolean };
  /** PO 2026-10-20: this session's manual device jobs are not held to the window. */
  admin_window_bypass?: boolean;
}
