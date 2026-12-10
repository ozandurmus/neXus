/**
 * Event trigger silent-source notice setting client (Operations > Event trigger; `GET/PUT /api/v2/event-trigger/silence-days`;
 * CLI `event-trigger-silence-days` / `event-trigger-silence-days-set`): after how many days without a policy-install event a
 * source gets the informational notice. Kept out of adminApi.ts on purpose. The server owns the bounds, the default and whether
 * the caller may write; the card prints only what the answer says.
 */
import { call } from "./apiClient";

export type EventTriggerSilenceSource = "STORED" | "DEFAULT";

export interface EventTriggerSilenceSetting {
  readonly silence_days: number;
  readonly default: number;
  readonly min: number;
  readonly max: number;
  /** A stored value above this answers with a plain warning; it is never refused. */
  readonly warn_above: number;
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

export const putEventTriggerSilenceDays = (body: { readonly silence_days: number; readonly reason: string }) =>
  call<EventTriggerSilenceAnswer>(EVENT_TRIGGER_SILENCE_PATH, "PUT", body);
