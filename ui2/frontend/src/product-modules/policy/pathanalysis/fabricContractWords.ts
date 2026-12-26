import type { Tone } from "../../../ui-kit/tone";

/** The words of a fabric step's contract answer (ACI-contracts amendment 2026-12-25 §1, §2 and §6). */

export interface FabricAnswerView {
  /** The closed answer; anything the screen does not know is UNKNOWN, never a pass. */
  readonly answer: "PERMITTED" | "BLOCKED" | "PARTLY" | "UNKNOWN";
  readonly word: string;
  readonly tone: Tone;
  readonly sentence: string;
}

const ANSWERS: Readonly<Record<FabricAnswerView["answer"], FabricAnswerView>> = {
  PERMITTED: { answer: "PERMITTED", word: "Permitted", tone: "ok", sentence: "The fabric permits both the first packet and the reply." },
  BLOCKED: { answer: "BLOCKED", word: "Blocked", tone: "bad", sentence: "The fabric drops the first packet." },
  PARTLY: { answer: "PARTLY", word: "Partly", tone: "warn", sentence: "The fabric lets only part of this connection through." },
  UNKNOWN: { answer: "UNKNOWN", word: "UNKNOWN", tone: "unknown", sentence: "Whether the fabric lets this traffic through is not known." },
};

export function fabricAnswerView(answer: string): FabricAnswerView {
  return Object.prototype.hasOwnProperty.call(ANSWERS, answer) ? ANSWERS[answer as FabricAnswerView["answer"]] : ANSWERS.UNKNOWN;
}

/** At most this many group pairs are listed; the rest is "+N more". */
export const FABRIC_PAIRS_NAMED = 10;

export const FABRIC_NOT_A_VERDICT = "This fabric answer does not change the path's verdict yet.";

const NOT_READ: Readonly<Record<string, string>> = {
  TABOO: "taboo contracts",
  CONTRACT_INTERFACE: "imported contract interfaces",
  CONTRACT_INHERITANCE: "contract inheritance",
  INTRA_GROUP_CONTRACT: "contracts inside one group",
  LABEL_OR_EXCEPTION: "labels and exceptions",
  ENDPOINT_SECURITY_GROUP: "endpoint security groups",
  L2OUT_GROUP: "L2Out external groups",
  MULTI_SITE: "whether the fabric is stretched across sites",
  SHUT_DOWN_GROUP: "shut-down groups",
  ENFORCEMENT_DIRECTION: "the policy enforcement direction",
};

/** A kind the table does not know is written as it is, never dropped. */
export function fabricNotReadWord(kind: string): string {
  return NOT_READ[kind] ?? kind;
}
