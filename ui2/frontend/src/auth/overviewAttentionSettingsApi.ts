/**
 * Home attention thresholds client (Administration > Home attention; `GET/PUT /api/v2/overview/attention-settings`; CLI
 * `overview-attention-settings` / `overview-attention-settings-set`): how old a newest backup may be, how many days ahead a
 * license end counts as "soon", and how many days back the unknown-actor change row looks. Kept out of adminApi.ts on
 * purpose. The Home list reads the answer through `thresholdsOf` (attentionRules.ts: the defaults when the answer is unusable).
 */
import { call } from "./apiClient";

export const OVERVIEW_ATTENTION_SETTINGS_PATH = "/api/v2/overview/attention-settings";

/** The three settings by their wire names. */
export interface AttentionSettingValues {
  backup_stale_days: number;
  license_soon_days: number;
  change_window_days: number;
}

export interface OverviewAttentionSettingsView extends AttentionSettingValues {
  defaults: AttentionSettingValues;
  min: AttentionSettingValues;
  max: AttentionSettingValues;
  updated_at: string | null;
  /** The caller's own write permission, decided by the server. */
  can_write: boolean;
}

export const getOverviewAttentionSettings = () => call<OverviewAttentionSettingsView>(OVERVIEW_ATTENTION_SETTINGS_PATH, "GET");

/** Any non-empty subset of the three settings; the server validates the whole body before it stores anything. */
export const saveOverviewAttentionSettings = (values: Partial<AttentionSettingValues>) =>
  call<OverviewAttentionSettingsView>(OVERVIEW_ATTENTION_SETTINGS_PATH, "PUT", values);
