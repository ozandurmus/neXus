import type { TargetSummary } from "../src/auth/adminApi";

/** A DeviceSummary-shaped test fixture: only the fields a target summary carries are read. */
interface DeviceFixture {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly vendor_hint?: string;
  readonly role?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly ha_peer_unconfirmed?: boolean;
  readonly backup_target?: boolean;
  readonly enrollment_state?: string;
  readonly ha_role?: string | null;
  readonly inventory_collected_at?: string | null;
}

/**
 * The `GET /api/v2/targets/summary` answer for device fixtures. The Backups screen and the Operations failover cluster
 * list read this narrow list instead of `/devices` (module structure step 2: a backup_admin may not read the inventory),
 * so their tests answer it from the same fixtures they used to answer `/devices` with.
 */
export function targetSummariesOf(devices: readonly DeviceFixture[]): { targets: TargetSummary[] } {
  return {
    targets: devices.map((d) => ({
      device_id: d.device_id,
      display_name: d.hostname ?? null,
      vendor_hint: d.vendor_hint ?? "",
      role: d.role ?? null,
      cluster_member_ref: d.cluster_member_ref ?? null,
      ha_peer_unconfirmed: d.ha_peer_unconfirmed ?? false,
      backup_capable: true,
      backup_target: d.backup_target ?? false,
      enrollment_state: d.enrollment_state ?? "ENROLLED",
      ha_role: d.ha_role ?? null,
      inventory_collected_at: d.inventory_collected_at ?? null,
    })),
  };
}
