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

## 2026-12-28 -- of a policy and its copy, the installed one counts

**RATIFIED -- PO APPROVED 2026-12-28** (chat). It amends the rule above and the physical-unit binding of section 5.

Question (verbatim): "Kopya politikada \"yüklü\" görüneni esas alayım mı?" ("When there is a copy, shall I take the
policy that is shown as installed?"). Answer (verbatim): "Yüklü görüneni al tabiki. Clone'lerle uğraşmıyoruz." ("Of
course take the installed one. We do not bother with clones.")

Measured on the live product, 2026-12-28 (counts only): all 21 readable paths stopped at one virtual firewall with
`POLICY_BINDING_AMBIGUOUS`; 13 firewall names are a target of a policy and of its copy; for all 13 the management's
stored list says which policy is installed.

### Rule

It applies only when more than one policy matches a unit and all are Check Point policies of the same management source
and domain, for a virtual system (tie by name) and for a physical unit (device and context) alike.

- The firewall's object is found in the stored `gateways-and-servers` list of that source and domain by exact equality:
  the uid of the inventory link, else the exact name. The name is used only on a completely read list, because a partial
  one cannot exclude a second object of that name. No word in a policy or firewall name decides anything.
- The policy that object names with `installed == true` is bound, when it is exactly one of the candidates and, for a
  virtual system, it has exactly one target of the name.
- Otherwise the hop stays `POLICY_BINDING_AMBIGUOUS`: no stored list, no object or two objects, `installed` false or
  absent, a policy name that is none of the candidates, two installed policies.
- One policy with two targets stays ambiguous. One matching policy is bound as before, without reading the list.

The hop carries the note `POLICY_INSTALLED_ONE_OF_SEVERAL` and the time the list was read. The list is read at most
once per query and only when needed. The rules read behind a path unit (`PathFirewallRules`) follow the same rule.

Not covered: Source reach uses the two tests of the virtual system tie and not the tie itself, so it still sees both
policies on such a unit and names no single one. No device command, no new stored evidence, no setting.
