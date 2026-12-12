/**
 * Event trigger settings client (Operations > Event trigger; `GET/PUT /api/v2/event-trigger/silence-days`; CLI
 * `event-trigger-silence-days` / `event-trigger-silence-days-set`): after how many days without a policy-install event a
 * source gets the informational notice, and the two liveness windows of an event source (relay heartbeat window, reconnect
 * grace). Kept out of adminApi.ts on purpose. The server owns the bounds, the default and whether
 * the caller may write; the card prints only what the answer says.
 */
import { call } from "./apiClient";

/** `DEFAULT_UNREADABLE`: the stored setting could not be read, so the shipped defaults are in use. */
export type EventTriggerSilenceSource = "STORED" | "DEFAULT" | "DEFAULT_UNREADABLE";

export interface EventTriggerSilenceSetting {
  readonly silence_days: number;
  readonly default: number;
  readonly min: number;
  readonly max: number;
  /** A stored value above this answers with a plain warning; it is never refused. */
  readonly warn_above: number;
  /** Relay heartbeat window in minutes: a heartbeat older than this shows the source as stale. */
  readonly heartbeat_window_minutes: number;
  readonly heartbeat_window_default: number;
  readonly heartbeat_window_min: number;
  readonly heartbeat_window_max: number;
  readonly heartbeat_window_warn_above: number;
  /** Reconnect grace in minutes: a persistent TLS source without a session for longer shows as disconnected. */
  readonly reconnect_grace_minutes: number;
  readonly reconnect_grace_default: number;
  readonly reconnect_grace_min: number;
  readonly reconnect_grace_max: number;
  readonly reconnect_grace_warn_above: number;
  readonly source: EventTriggerSilenceSource;
  readonly updated_at: string | null;
  readonly may_write: boolean;
}

export interface EventTriggerSilenceAnswer {
  readonly silence_setting: EventTriggerSilenceSetting;
  /** Only on a PUT answer. */
  readonly changed?: boolean;
  /** Only on a PUT answer for a value above `warn_above`; never a refusal. */
  readonly warning?: string;
}

export const EVENT_TRIGGER_SILENCE_PATH = "/api/v2/event-trigger/silence-days";

export const getEventTriggerSilenceDays = () => call<EventTriggerSilenceAnswer>(EVENT_TRIGGER_SILENCE_PATH, "GET");

/** The numbers a write names (a number left out stays as stored; at least one is named) and the reason. */
export interface EventTriggerSilenceWrite {
  readonly silence_days?: number;
  readonly heartbeat_window_minutes?: number;
  readonly reconnect_grace_minutes?: number;
  readonly reason: string;
}

export const putEventTriggerSilenceDays = (body: EventTriggerSilenceWrite) =>
  call<EventTriggerSilenceAnswer>(EVENT_TRIGGER_SILENCE_PATH, "PUT", body);
