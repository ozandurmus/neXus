import { flagWords } from "./zoneMatrixSummaryUi";
import type { Tone } from "../../../ui-kit/tone";

/**
 * What each Zone Matrix finding flag means, one closed table. The sentences follow
 * docs/design/ZONE_MATRIX_CONTRACT.md (5.4 to 5.6, 7.2 and the install-on line of the vendor table).
 * `outsideHeadline` is true only for the two flags the contract excludes from the headline count (7.2).
 */
export interface ZoneMatrixFlagMeaning {
  /** The short label printed on the chip. */
  readonly word: string;
  /** What the flag means, in the words of the contract. */
  readonly sentence: string;
  /** True when a finding carrying this flag is listed but not counted in the headline. */
  readonly outsideHeadline: boolean;
}

export const OUTSIDE_HEADLINE_LABEL = "Outside the headline";
export const OUTSIDE_HEADLINE_SENTENCE =
  "This finding is listed and reported, but it is not counted in the headline.";

const COUNTED = "The finding is worded \"conditionally permits\" and is counted in the headline.";

const TABLE: Readonly<Record<string, ZoneMatrixFlagMeaning>> = {
  IDENTITY_IGNORED: {
    word: flagWords("IDENTITY_IGNORED"),
    sentence: `The rule narrows by identity (source user), which the upper bound ignores. ${COUNTED}`,
    outsideHeadline: false,
  },
  TIME_IGNORED: {
    word: flagWords("TIME_IGNORED"),
    sentence: `The rule narrows by time (a schedule), which the upper bound ignores. ${COUNTED}`,
    outsideHeadline: false,
  },
  CONDITION_IGNORED: {
    word: flagWords("CONDITION_IGNORED"),
    sentence: `The rule narrows by a VPN or content condition, which the upper bound ignores. ${COUNTED}`,
    outsideHeadline: false,
  },
  COVERED_BY_EARLIER_DENY: {
    word: flagWords("COVERED_BY_EARLIER_DENY"),
    sentence: "An earlier deny rule with the same install targets fully covers this rule, so it is never reached. "
      + "The finding is counted in the headline and shown in the split \"covered by an earlier rule\".",
    outsideHeadline: false,
  },
  INLINE_LAYER_COVER: {
    word: flagWords("INLINE_LAYER_COVER"),
    sentence: "An earlier Apply Layer rule covers this rule, so it is never reached. "
      + "The finding is counted in the headline and shown in the split \"covered by an earlier rule\".",
    outsideHeadline: false,
  },
  DENIED_BY_OTHER_ORDERED_LAYER: {
    word: flagWords("DENIED_BY_OTHER_ORDERED_LAYER"),
    sentence: "The package has more than one ordered layer, and another ordered layer denies the violation witness. "
      + "The finding is listed but not counted in the headline.",
    outsideHeadline: true,
  },
  OTHER_ORDERED_LAYERS_UNKNOWN: {
    word: flagWords("OTHER_ORDERED_LAYERS_UNKNOWN"),
    sentence: "The package has more than one ordered layer, and another ordered layer could not be decided "
      + "(cleanup not collected, no TCP or UDP witness, or an incomplete snapshot). "
      + "The finding is listed but not counted in the headline.",
    outsideHeadline: true,
  },
  NAT_MAY_APPLY: {
    word: flagWords("NAT_MAY_APPLY"),
    sentence: "Only a translated (post-NAT) view of the destination violates. "
      + "Whether the translation applies before this rule is not proven.",
    outsideHeadline: false,
  },
  NAT_PORT_SPLIT: {
    word: flagWords("NAT_PORT_SPLIT"),
    sentence: "One public address is translated by port to servers in different zones. "
      + "It is evaluated per translation, because address-only zones cannot express it.",
    outsideHeadline: false,
  },
  INSTALL_ON_UNRESOLVED: {
    word: flagWords("INSTALL_ON_UNRESOLVED"),
    sentence: "Install-on did not resolve to enrolled devices by equality, "
      + "so the install targets listed are all targets of the package.",
    outsideHeadline: false,
  },
  DEFAULT_RULE: {
    word: flagWords("DEFAULT_RULE"),
    sentence: "A flag the contract lists for default-rule findings. No further claim is made here.",
    outsideHeadline: false,
  },
};

/** The meaning of a flag token. An unknown token keeps the generic words and the token itself, never dropped. */
export function flagMeaning(token: string): ZoneMatrixFlagMeaning {
  const known = Object.prototype.hasOwnProperty.call(TABLE, token) ? TABLE[token] : undefined;
  if (known) return known;
  return {
    word: flagWords(token),
    sentence: `Flag ${token}: this screen has no description for it.`,
    outsideHeadline: false,
  };
}

/** True when any flag of the finding takes it out of the headline count. */
export function anyOutsideHeadline(flags: readonly string[]): boolean {
  return flags.some((x) => flagMeaning(x).outsideHeadline);
}

export const KNOWN_ZONE_MATRIX_FLAGS: readonly string[] = Object.keys(TABLE);

/**
 * The HA pair outcome of a finding in words (contract amendment 2026-11-30 A.1 Q2). A pair is counted once in the headline
 * only when its outcome is `SAME`; `HA_POLICY_DIVERGENT` and `UNKNOWN` count each member. An outcome word this screen
 * does not know reads as `UNKNOWN`; a finding with no outcome (null or absent) shows nothing: a pairing is never invented.
 */
export interface HaPairMeaning {
  readonly word: string;
  readonly sentence: string;
  readonly tone: Tone;
}

export function haPairMeaning(
  outcome: string | null | undefined, sameContentAsPeer: boolean | undefined,
): HaPairMeaning | null {
  if (outcome === null || outcome === undefined || outcome === "") return null;
  if (outcome === "SAME") {
    return sameContentAsPeer === true
      ? {
        word: "Same content as its HA peer (counted once in the headline)",
        sentence: "The pair's policies carry the same content. The headline counts the pair once, through the other member; "
          + "this member's finding stays listed.",
        tone: "neutral",
      }
      : {
        word: "HA pair, same content (this member is the counted one)",
        sentence: "The pair's policies carry the same content. The headline counts the pair once, through this member.",
        tone: "neutral",
      };
  }
  if (outcome === "HA_POLICY_DIVERGENT") {
    return {
      word: "HA pair differs: both members counted",
      sentence: "The two members of the HA pair carry different policy content, so the headline counts each member.",
      tone: "attn",
    };
  }
  return {
    word: "HA pair unknown: both members counted",
    sentence: "Whether the two members of the HA pair carry the same content could not be established, "
      + "so the headline counts each member. Pairs are never merged on a member's claim about its peer.",
    tone: "unknown",
  };
}
