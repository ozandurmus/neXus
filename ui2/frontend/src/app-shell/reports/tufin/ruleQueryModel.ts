import type { RuleQueryRequest, RuleQueryStored, RuleQueryType } from "../../../modules/reporting/ruleQueryApi";

export const DEFAULT_PORTS = "21, 22, 23, 80, 389, 3389, 8080";

export const RULE_QUERIES: Readonly<Record<RuleQueryType, { readonly title: string; readonly about: string; readonly groups: readonly string[] }>> = {
  OPEN_FROM_INTERNET: { title: "Open from the internet", about: "Which rules let an outside or any source reach our networks?",
    groups: ["ANY_SOURCE", "SPECIFIC_EXTERNAL_SOURCE"] },
  OPEN_TO_INTERNET: { title: "Open to the internet", about: "Which rules let our networks reach an outside or any destination?",
    groups: ["ANY_DESTINATION", "SPECIFIC_EXTERNAL_DESTINATION"] },
  ANY_ANY: { title: "Any to any", about: "Which permit rules have any as source and as destination?", groups: ["ANY_ANY"] },
  BY_ADDRESS: { title: "Rules for these addresses", about: "Which permit rules match the addresses you give?", groups: ["MATCH"] },
};

export const GROUP_WORDS: Readonly<Record<string, string>> = {
  ANY_SOURCE: "Any source", SPECIFIC_EXTERNAL_SOURCE: "Specific external source", ANY_DESTINATION: "Any destination",
  SPECIFIC_EXTERNAL_DESTINATION: "Specific external destination", ANY_ANY: "Any to any", MATCH: "Matching rules",
  NOT_EVALUATED: "Not evaluated",
};

export const ZONE_WORDS: Readonly<Record<string, string>> = {
  ANY: "all", EXTERNAL: "external", INTERNAL: "internal", MIXED: "mixed", UNKNOWN: "unknown", NONE: "no zone",
};

const NOT_READ_WORDS: Readonly<Record<string, string>> = {
  DEVICE_NOT_LISTED: "Not in the Tufin device list",
  NO_INTERFACE_NETWORKS: "Overwatch has no interface networks for this firewall",
  NO_ACCESS_LIST_BINDINGS: "No access-list bindings were read",
  NO_OWN_NETWORKS: "No own network to compare with",
  NO_RULES: "No rule was read",
  VENDOR_NOT_SUPPORTED: "This vendor is not evaluated",
  INSTALLED_POLICY_UNKNOWN: "The installed policy is not known",
  INSTALLED_POLICY_RULES_NOT_FOUND: "The rules of the installed policy were not found",
  EVALUATION_FAILED: "The rules could not be evaluated",
};

const WARNING_WORDS: Readonly<Record<string, string>> = {
  NO_PUBLIC_NETWORKS_GIVEN: "No own public network was given.",
  PUBLIC_NETWORKS_HOLD_PRIVATE_SPACE: "The public networks hold private address space.",
  NO_ADDRESS_GIVEN_EVERY_PERMIT_MATCHES: "No address was given, so every permit rule matches.",
  SOURCE_ADDRESSES_IGNORED_ANY_ONLY: "Source addresses are ignored because only any source is asked.",
  DESTINATION_ADDRESSES_IGNORED_ANY_ONLY: "Destination addresses are ignored because only any destination is asked.",
};

export const warningWords = (code: string) => WARNING_WORDS[code] ?? code;

export const notReadWords = (code: string | null) => code === null ? "Not asked" : NOT_READ_WORDS[code] ? `${NOT_READ_WORDS[code]} (${code})` : code;

const VIA_WORDS: Readonly<Record<string, string>> = {
  POLICY: "an Overwatch policy", DEVICE_NAME: "an Overwatch device", CLUSTER_NAME: "an Overwatch cluster",
  POLICY_TARGET_NAME: "an Overwatch policy, by the name of its installation target",
};

/** What a name was asked as and what it was resolved to. */
export const askedWords = (name: string, via: string, byAddress: boolean | undefined, firewall: string) =>
  `asked ${name}: ${VIA_WORDS[via] ?? via} → ${firewall}${byAddress ? " (found by management address)" : ""}`;

export const ownNetworkGapWords = (gap: { readonly bound: number; readonly unknown: number; readonly boundToAll: boolean }) =>
  `${gap.bound === 0 ? "no firewall is bound to it in Overwatch, so no own network is known"
    : `own networks not known for ${gap.unknown} of ${gap.bound} firewalls`}${
    gap.boundToAll ? "; a policy is installed on All, whose firewalls are not bound" : ""}`;

const behind = (type: string) =>
  `rules ${type === "OPEN_TO_INTERNET" ? "from" : "towards"} other addresses behind this firewall`;

/** A firewall judged without its own networks. */
export const publicOnlyWords = (type: string, reason: string) =>
  `judged with the given public networks only (${reason}); ${behind(type)} were not judged`;

/** Added to an empty table, so a missing network is not read as "no rule". */
export const notJudgedWords = (type: string, firewalls: number) =>
  firewalls === 0 ? "" : ` On ${firewalls} firewalls ${behind(type)} were not judged.`;

/** A capped list in words. */
export function capped(values: readonly string[], max = 20): string {
  return values.length > max ? `${values.slice(0, max).join(", ")} +${values.length - max} more` : values.join(", ");
}

/** Firewall names and ports: one per line or separated by commas or semicolons; a name may hold spaces. */
export function entries(text: string): string[] {
  return [...new Set(text.split(/[\n,;]+/).map(v => v.trim()).filter(v => v !== ""))];
}

/** Addresses and networks may also be separated by spaces. */
export function addressEntries(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).filter(v => v !== ""))];
}

export interface QueryForm {
  readonly targets: string;
  readonly ports: string;
  readonly publicNetworks: string;
  readonly sources: string;
  readonly destinations: string;
  readonly sourceAnyOnly: boolean;
  readonly destinationAnyOnly: boolean;
  readonly serviceAnyOnly: boolean;
  readonly leaveOutUserRules: boolean;
  readonly includeInterfaceNetworks: boolean;
}

export const NEW_FORM: QueryForm = {
  targets: "", ports: DEFAULT_PORTS, publicNetworks: "", sources: "", destinations: "", sourceAnyOnly: false,
  destinationAnyOnly: false, serviceAnyOnly: false, leaveOutUserRules: true, includeInterfaceNetworks: true,
};

export function requestOf(type: RuleQueryType, form: QueryForm): RuleQueryRequest {
  const internet = type === "OPEN_FROM_INTERNET" || type === "OPEN_TO_INTERNET";
  const byAddress = type === "BY_ADDRESS";
  return {
    type, targets: entries(form.targets), ports: entries(form.ports),
    publicNetworks: internet ? addressEntries(form.publicNetworks) : [],
    sourceAddresses: byAddress ? addressEntries(form.sources) : [],
    destinationAddresses: byAddress ? addressEntries(form.destinations) : [],
    sourceAnyOnly: byAddress && form.sourceAnyOnly, destinationAnyOnly: byAddress && form.destinationAnyOnly,
    serviceAnyOnly: type === "ANY_ANY" && form.serviceAnyOnly, leaveOutUserRules: form.leaveOutUserRules,
    includeInterfaceNetworks: !internet || form.includeInterfaceNetworks,
  };
}

export function formOf(input: RuleQueryStored): QueryForm {
  const lines = (values: readonly string[] | undefined) => (values ?? []).join("\n");
  return {
    targets: lines(input.targets), ports: (input.ports ?? []).join(", "), publicNetworks: lines(input.publicNetworks),
    sources: lines(input.sourceAddresses), destinations: lines(input.destinationAddresses),
    sourceAnyOnly: input.sourceAnyOnly ?? false, destinationAnyOnly: input.destinationAnyOnly ?? false,
    serviceAnyOnly: input.serviceAnyOnly ?? false, leaveOutUserRules: input.leaveOutUserRules ?? true,
    includeInterfaceNetworks: !input.leaveOutInterfaceNetworks,
  };
}

export function queryError(err: unknown): string {
  const e = err as { status?: number; body?: Record<string, unknown> } | undefined;
  const code = typeof e?.body?.error === "string" ? e.body.error : null;
  const reason = typeof e?.body?.message === "string" ? e.body.message : typeof e?.body?.reason === "string" ? e.body.reason : null;
  if (reason) return code && /^[A-Z][A-Z0-9_]+$/.test(code) ? `${code}: ${reason}` : reason;
  if (e?.status === 403) return "This session may not do this.";
  return "The Tufin query service could not be reached.";
}
