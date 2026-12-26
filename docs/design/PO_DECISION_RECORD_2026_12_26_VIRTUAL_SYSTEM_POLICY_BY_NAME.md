# PO Decision Record — 2026-12-26 — A Check Point virtual system is tied to its policy by the exact name its gateways report

## Status

**RATIFIED -- PO APPROVED 2026-12-26** (chat). It amends section 5 of `PATH_ANALYSIS_DESIGN.md` for this one relation
and no other.

## Question and answer

The Product Owner was asked whether the rule that ties a virtual firewall to its policy by its name is added to the path
calculation, after being told: 26 of 26 reported names exist in the management, the policy is tied only where the name is
found on a single device or cluster, an unclear one is not tied, and Source reach already uses the rule.

Answer (verbatim): "Evet, ekle" ("yes, add it").

## Measured, 2026-12-26 (counts only)

17 Check Point gateways report 26 virtual systems; every name is a policy target's name, 25 belong to exactly one policy
and one target. Before this change every such hop of a path was `POLICY_CONTEXT_UNPROVEN`.

## Rule

A Check Point unit whose topology context is a VSID is tied to the policy target whose name is the virtual system's name:

- the name is the one the unit's gateways report for that VSID in their latest inventory run (`VirtualSystemLookup`: the
  members of exactly one cluster or standalone gateway, one VSID; no pattern match, no case or space change);
- the target of that name is one that may be a virtual system (no inventory run of its own, or bound to a virtual
  system), and there is exactly one, in exactly one policy.

The rest of the binding (`policy_target_binding` rows, staleness, out of sync) then runs with that target's device id and
context. The hop carries the note `POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME`.

Refused, each with its own reason: `VIRTUAL_SYSTEM_NAME_NOT_REPORTED`, `VIRTUAL_SYSTEM_NAME_NOT_ONE` (unrelated
gateways, two VSIDs, or members that report different names), `VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET`,
`POLICY_BINDING_AMBIGUOUS` (two policies or two targets). VSID 0, the physical context and every other vendor are
unchanged.

## Not covered

No device command, no new stored evidence, no setting. A Check Point VSID is still never compared with the
virtual-system reference a policy target carries.
