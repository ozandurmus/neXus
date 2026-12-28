/**
 * The words of the Policy lookup reasons (ASA_FORTIGATE_POLICY_DESIGN_2026_11_14.md, PO_DECISION_RECORD_2026_11_14_ASA_FORTIGATE_POLICY_MODEL.md:
 * A0-ASA-1..5, A0-FG-3/10/18/19/20). The engine answers with a closed phrase (`PolicyLookup.REASONS` and the rule-level `Unknown`
 * texts of `PolicyNormalization`); the screen says it as one sentence: what the engine could not decide, whether it is a
 * collection gap (a refresh may clear it), an engine limit (it will not clear) or a policy fact, and what the operator can do.
 * Nothing here decides anything: wording only. The raw phrase stays visible after the sentence, and a phrase this table does
 * not know is shown as received, never as an empty string and never as an OK.
 *
 * Not in the table (they print as received): "first matching rule", "all ordered layers allowed", "same security level; ..." and
 * "same interface; ..." (ASA), "service-wide query requires partitioning", "inline layer evaluation unsupported",
 * "unsupported rulebase", "zone rule type constraint" and the object-value phrases ("unsupported address representation",
 * "missing address values", "ambiguous object values", "unsupported object members", "unsupported service constraint",
 * "missing service values", "unsupported port expression", "invalid port range"). The table is capped at 45 entries.
 */
export const LOOKUP_REASON_WORDS: Readonly<Record<string, string>> = {
  // PolicyLookup.java:13 (CP_CLEANUP)
  "implicit cleanup action not collected":
    "Collection gap: the implicit cleanup action of this Check Point policy was not collected, so what happens to a flow no rule matches is unknown; refresh the policy snapshot.",
  // PolicyLookup.java (CP_END_DROPS, CP_END_ACCEPTS): the layer's own setting, read from the management
  "no rule matched; the end of the layer drops it":
    "Policy fact: no rule of the Check Point layer matched the flow, and the layer is set to drop what no rule matches, so the flow is denied.",
  "no rule matched; the end of the layer accepts it":
    "Policy fact: no rule of the Check Point layer matched the flow, and the layer is set to accept what no rule matches, so the flow is allowed.",
  // PolicyLookup.java:14 (PAN_INTRAZONE)
  "no rule matched; intrazone-default applies (allow by default, override not collected)":
    "Collection gap: no rule matched and the intrazone default would apply, but a changed default (override) was not collected, so the answer stays unknown; refresh the snapshot.",
  // PolicyLookup.java:15 (PAN_INTERZONE)
  "no rule matched; interzone-default applies (deny by default, override not collected)":
    "Collection gap: no rule matched and the interzone default would apply, but a changed default (override) was not collected, so the answer stays unknown; refresh the snapshot.",
  // PolicyLookup.java:17 (ASA_IMPLICIT_DENY)
  "no rule matched; implicit deny of the access list":
    "Policy fact: no rule of the access list matched the flow, and an ASA access list ends with an implicit deny, so the flow is denied.",
  // PolicyLookup.java:18 (ASA_LEVEL_ALLOW)
  "no access list applies; higher to lower security level is allowed by default":
    "Policy fact: no access list applies and traffic from a higher to a lower security level is allowed by default on a Cisco ASA, so the flow is allowed.",
  // PolicyLookup.java:19 (ASA_LEVEL_UNPROVEN)
  "no access list applies; security-level default unproven":
    "Engine limit: no access list applies and the security levels do not prove the default for this direction, so the engine does not answer; check the interface levels in the rule viewer.",
  // PolicyLookup.java:22 (ASA_INTERFACE_UNKNOWN)
  "interface or security level not in the policy":
    "Collection gap: an interface name or its security level is not in the stored snapshot, so the default cannot be read; check the nameif spelling or refresh the snapshot.",
  // PolicyLookup.java:23 (ASA_RESULTS)
  "access list results":
    "At least one access list of the flow's path has an undecidable rule, so the combined result cannot be proven; open the listed rules to see why each one is undecidable.",
  // PolicyLookup.java:25 (FGT_IMPLICIT_DENY)
  "no rule matched; implicit deny":
    "Policy fact: no policy matched the flow and a FortiGate ends with an implicit deny, so the flow is denied.",
  // PolicyLookup.java:26 (FGT_INTRAZONE_UNKNOWN)
  "no rule matched; zone intrazone setting not evaluated":
    "Engine limit: no policy matched, and traffic inside one zone depends on the zone's intrazone setting, which the engine does not evaluate; check the zone in the FortiGate configuration.",
  // PolicyLookup.java:28 (FGT_VIP_PRIORITY_UNPROVEN, A0-FG-18); wording kept as shipped
  FGT_VIP_PRIORITY_UNPROVEN:
    "VIP priority unproven (FGT_VIP_PRIORITY_UNPROVEN): a later VIP policy may take precedence over an earlier ordinary rule",
  // PolicyLookup.java:30 (FGT_MATCH_VIP_UNPROVEN, A0-FG-20); wording kept as shipped
  FGT_MATCH_VIP_UNPROVEN:
    "VIP destination match unproven (FGT_MATCH_VIP_UNPROVEN): a deny rule with match-vip could match the mapped destination",
  // PolicyLookup.java (FGT_VIP_EXTIP_MAPPED_AGREE, A0-FG-19)
  FGT_VIP_EXTIP_MAPPED_AGREE:
    "VIP external and mapped address agree (FGT_VIP_EXTIP_MAPPED_AGREE): the policy list gave the same verdict when a VIP destination was read as its external address and as its mapped address",
  // PolicyLookup.java (FGT_VIP_EXTIP_MAPPED_UNPROVEN, A0-FG-19)
  FGT_VIP_EXTIP_MAPPED_UNPROVEN:
    "VIP external and mapped address differ (FGT_VIP_EXTIP_MAPPED_UNPROVEN): the policy list gave different verdicts when a VIP destination was read as its external address and as its mapped address, so none is proven",
  // PolicyLookup.java:33 (the ordered layers check in PolicyNormalization.java:82-105)
  "multiple ordered layers not evaluated":
    "Engine limit: the policy has several ordered layers whose order the engine cannot prove, so it does not answer; a refresh will not change this.",
  // PolicyLookup.java:237
  "ordered layer results":
    "At least one ordered layer has an undecidable rule, so the combined result cannot be proven; open the listed rules to see why each one is undecidable.",
  // PolicyLookup.java:304, :317, :322
  "earlier rule could match":
    "An earlier rule could match the flow and could not be ruled out, so a later rule is not a proven answer; open the listed rules to see why each one is undecidable.",
  // PolicyLookup.java (EVERY_POSSIBLE_RULE_ALLOWS, PO decision 2026-12-28)
  "every rule that could match allows":
    "Which rule matches is not certain, but every rule that could match allows; no rule is named as deciding, and the undecided rules are listed.",
  // PolicyLookup.java:147
  "partial query coverage":
    "The queried range splits into parts with different answers, so there is no single verdict; read the answer of each part below.",
  // PolicyLookup.java:64 (Budget.spend), :134, OfflineAnalysis.java:382
  "analysis budget":
    "Engine limit: the analysis budget ran out before the flow was decided; narrow the source or destination to a smaller range and look up again.",
  // PolicyLookup.java:120
  "snapshot collection incomplete":
    "Collection gap: the stored policy snapshot was not collected completely, so nothing is proven from it; refresh the policy snapshot.",
  // PolicyLookup.java:168-179
  "unsupported evaluation scope":
    "Engine limit: the policy's sections are arranged in a way the engine does not evaluate, so it does not answer; a refresh will not change this.",
  // PolicyLookup.java:282, :325, :513 (CP target, PAN and FGT zone, ASA interface; see the vendor override below)
  "zone or target required":
    "The lookup needs a zone or an install-on target that was not given; fill the zone or target field and look up again.",
  // PolicyLookup.java:123, :285
  "target context unproven":
    "The device or context asked for is not among the targets of this policy, so the install-on scope cannot be proven; check the target and context fields.",
  // PolicyLookup.java:275
  "application constraint":
    "Engine limit: a rule depends on an application, which an address and a port cannot prove, so the engine does not answer; a refresh will not change this.",
  // PolicyNormalization.java:298 (listed in PolicyLookup.java:36)
  "unsupported rule constraint":
    "Engine limit: a rule carries a condition the engine does not read, so it could match the flow; a refresh will not change this.",
  // PolicyNormalization.java:258
  "zone evidence not collected":
    "Collection gap: the zones or interfaces of a rule were not collected, so its placement is unknown; refresh the policy snapshot.",
  // PolicyNormalization.java:259
  "zone membership not evaluated":
    "Engine limit: a rule is placed by a zone whose members the engine does not evaluate, so the rule could match; a refresh will not change this.",
  // PolicyNormalization.java:261
  "install-on evidence not collected":
    "Collection gap: the install-on targets of a rule were not collected, so the engine cannot tell where it applies; refresh the policy snapshot.",
  // PolicyNormalization.java:262
  "enabled state is unknown":
    "Collection gap: it is not known whether a rule is enabled, so it could match the flow; refresh the policy snapshot.",
  // PolicyNormalization.java:268
  "non-terminal or unknown action":
    "Engine limit: a rule has an action that neither accepts nor drops the flow outright, so the engine cannot take it as the answer; open the rule to read the action.",
  // PolicyNormalization.java:276
  "time or content constraint":
    "Engine limit: a rule is limited by a time window or content inspection, which the engine does not evaluate, so it could match; open the rule to read the limit.",
  // PolicyNormalization.java:278, :281, :283
  "user or category constraint":
    "Engine limit: a rule is limited to a user or a URL category, which an address and a port cannot prove, so it could match; open the rule to read the limit.",
  // PolicyNormalization.java:294
  "unresolved install-on selector":
    "Collection gap: an install-on target of a rule is not resolved in the snapshot, so where the rule applies is unknown; refresh the policy snapshot.",
  // PolicyNormalization.java:300
  "time evidence not collected":
    "Collection gap: the time restriction of a Check Point rule was not collected, so the rule could match; refresh the policy snapshot.",
  // PolicyNormalization.java:867, :932, :965, :984, :1261
  "negated selector":
    "Engine limit: a rule negates a source, destination or service cell, which the engine does not evaluate there, so it could match; open the rule to read the cell.",
  // PolicyNormalization.java:870, :933, :966, :985
  "missing selector":
    "Collection gap: a source, destination or service cell of a rule came back empty, so what the rule matches is unknown; refresh the policy snapshot.",
  // PolicyNormalization.java:891, :894, :1086, OfflineAnalysis.java:399
  "unresolved object":
    "Collection gap: an object the rule refers to is not resolved in the snapshot, so its addresses or ports are unknown; refresh the policy snapshot.",
  // PolicyHygiene.java:27 (ACCESS_ROLE_CONSTRAINT), thrown at PolicyNormalization.java:892
  "access-role or identity constraint":
    "Engine limit: a rule is limited by an access role or an identity, which an address and a port cannot prove, so it could match; open the rule to read the limit.",
  // PolicyNormalization.java:893, :901, :908, :973, :992, :1020, :1072-1099
  "dynamic or unsupported object type":
    "Engine limit: a rule refers to an object whose members change at run time or whose type the engine does not read, so it could match; a refresh will not change this.",
  // PolicyNormalization.java:895, :1001, :1089
  "group cycle or depth limit":
    "Engine limit: an object group nests too deeply or refers to itself, so the engine stopped reading it; check the group in the rule viewer.",
  // PolicyNormalization.java:902, :1000, :1094
  "empty or dynamic group":
    "Engine limit: an object group is empty or its members change at run time, so what it covers is unknown; open the group in the rule viewer.",
  // Check Point gateway-object phrase (lane G1330, PolicyHygiene); not a PolicyNormalization text on every branch
  "gateway object address list not marked complete":
    "Collection gap: the address list of a gateway object is not marked complete, so addresses may be missing; refresh the policy snapshot.",
};

/** The same reason read for one vendor, where the generic sentence would name the wrong thing (zone, target or interface). */
const VENDOR_WORDS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "zone or target required": {
    // PolicyLookup.java:282 (CP, PAN), :325 (PAN, FGT), :513 (ASA)
    CP: "The lookup needs an install-on target that was not given; fill the install-on target field and look up again.",
    ASA: "The lookup needs an ingress and an egress interface (nameif) that were not given; fill both interface fields and look up again.",
    PAN: "The lookup needs a source and a destination zone that were not given; fill both zone fields and look up again.",
    FGT: "The lookup needs an ingress and an egress interface that were not given; fill both interface fields and look up again.",
  },
};

/**
 * The reason split for the screen: the sentence and, when the sentence does not carry it already, the raw phrase that follows it
 * in parentheses. A reason this table does not know has no sentence: it is returned as received (`raw` null); an absent reason is
 * the empty string.
 */
export function lookupReasonParts(reason: string | undefined, vendor?: string): { sentence: string; raw: string | null } {
  if (!reason) return { sentence: "", raw: null };
  const generic = Object.prototype.hasOwnProperty.call(LOOKUP_REASON_WORDS, reason) ? LOOKUP_REASON_WORDS[reason] : undefined;
  if (generic === undefined) return { sentence: reason, raw: null };
  const byVendor = vendor && Object.prototype.hasOwnProperty.call(VENDOR_WORDS, reason) ? VENDOR_WORDS[reason][vendor] : undefined;
  const sentence = byVendor ?? generic;
  return { sentence, raw: sentence.includes(`(${reason})`) ? null : reason };
}

/** The reason as one string: the sentence, then the raw phrase in parentheses. */
export function lookupReasonWords(reason: string | undefined, vendor?: string): string {
  const { sentence, raw } = lookupReasonParts(reason, vendor);
  return raw === null ? sentence : `${sentence} (${raw})`;
}
