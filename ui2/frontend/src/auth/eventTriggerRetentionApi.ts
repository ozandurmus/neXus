/**
 * Event trigger retention setting clients (Operations > Event trigger):
 * `GET/PUT /api/v2/event-trigger/event-retention` (CLI `event-trigger-event-retention[-set]`: how many days the durable
 * direct-syslog events and idle scopes are kept) and `GET/PUT /api/v2/event-trigger/counter-retention` (CLI
 * `event-trigger-counter-retention[-set]`: how many days the hourly receiver counters are kept). Kept out of adminApi.ts on
 * purpose. The server owns the bounds, the default and whether the caller may write; the cards print only what the answer says.
 */
import { call } from "./apiClient";

export type EventTriggerRetentionSource = "STORED" | "DEFAULT";

export interface EventTriggerRetentionSetting {
  readonly days: number;
  readonly default: number;
  readonly min: number;
  readonly max: number;
  readonly source: EventTriggerRetentionSource;
  readonly updated_at: string | null;
  readonly may_write: boolean;
}

/** A GET or PUT answer: the setting sits under `event_retention` or `counter_retention`. */
export interface EventTriggerRetentionAnswer {
  readonly event_retention?: EventTriggerRetentionSetting;
  readonly counter_retention?: EventTriggerRetentionSetting;
  /** Only on a PUT answer. */
  readonly changed?: boolean;
  /** Only on a PUT answer for a lowered window; never a refusal. */
  readonly warning?: string;
}

export const EVENT_TRIGGER_EVENT_RETENTION_PATH = "/api/v2/event-trigger/event-retention";
export const EVENT_TRIGGER_COUNTER_RETENTION_PATH = "/api/v2/event-trigger/counter-retention";

export interface EventTriggerRetentionBody { readonly days: number; readonly reason: string }

export const getEventTriggerEventRetention = () => call<EventTriggerRetentionAnswer>(EVENT_TRIGGER_EVENT_RETENTION_PATH, "GET");
export const putEventTriggerEventRetention = (body: EventTriggerRetentionBody) =>
  call<EventTriggerRetentionAnswer>(EVENT_TRIGGER_EVENT_RETENTION_PATH, "PUT", body);

export const getEventTriggerCounterRetention = () => call<EventTriggerRetentionAnswer>(EVENT_TRIGGER_COUNTER_RETENTION_PATH, "GET");
export const putEventTriggerCounterRetention = (body: EventTriggerRetentionBody) =>
  call<EventTriggerRetentionAnswer>(EVENT_TRIGGER_COUNTER_RETENTION_PATH, "PUT", body);
