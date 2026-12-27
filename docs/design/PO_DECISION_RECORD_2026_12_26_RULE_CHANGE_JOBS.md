# PO decision record -- 2026-12-26: rule change jobs (disable and delete of firewall rules)

**Status:** `RATIFIED -- PRODUCT OWNER DECISION, 2026-12-26`. The answers in section 1 are his. He was shown the text of section 2
and asked whether the exception and this record take effect; his answer: "Evet girsin devam et hardcore kodla". This record
approves no command: each line of section 3 needs his own approval, and the rule change job contract must be FROZEN, before the
first write.

## 1. Decided by the Product Owner (chat and polls, 2026-12-26)

- Request: a screen under Operations that disables or deletes a list of rules on Panorama or the Check Point manager, watched
  live, with a copy and a log of every operation, from the credential store, never with a password in code.
- "Katılmıyorum ve disable etme silme akışlarının hepsini istiyorum. Küçük adaylarda dener calisirligi kontrol ederiz."
- Rebuilt inside Overwatch with the method of his scripts (this answers "using those same scripts" of the 2026-12-18 record).
- Policy found automatically from UID or name.
- Delete 7 days after the disable; an administrator may delete earlier with a written reason (amends Q5-Q7 of the 2026-12-18
  record for these jobs).
- Rules per commit: "İsteğe bağlı değiştirilebilir pan ve CP için 500 olsun."
- Install and push: "Şimdilik kalsın ama tasarım dokümanı hazırlansim p2 olarak backloga koyulsun."
- One administrator approves. Account: "Herhangi bir user baglanabilir şu an için okuma hesabı uygun. Yakında script hesabı da
  bağlayacağım Store'a oradan o kullanılır olacak".
- Risky rule classes only when ticked; one read before and one proof after instead of two reads per rule; after a failed commit
  the lock stays and the person decides; rules with a full description are disabled without the text; rule copies kept one year,
  encrypted; the manager's certificate is accepted once and pinned for these jobs.

## 2. Amendments (in force, applied in the same change)

`AGENTS.md`, "Network action taxonomy", after the static route amendment:

> **PO Amendment (2026-12-26, rule disable and delete).** Disabling, enabling again, deleting and creating again a security rule
> on Panorama or a Check Point management domain, with the commit or publish that belongs to it, may run only as a rule change
> job under `docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md`; install and push stay prohibited.

`docs/AI_DEVELOPMENT_PROTOCOL.md`, both places that name the static route exception: the same operations under the same record.

`docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` section 5.1: "A menu entry may stand in the Operations group while its routes,
rights and writes belong to the `change` module."

## 3. Commands to approve before the first write

Approval is per line, after the contract is frozen. "Script" = the Product Owner's script sends the same request today.

| # | Manager | Request | Kind | Origin |
|---|---|---|---|---|
| P1 | Panorama | `type=keygen` | sign in | script |
| P2 | Panorama | `show system info`, `check pending-changes`, `show config list change-summary`, `show config-locks`, `show commit-locks`, `show jobs id <n>` | read | script |
| P3 | Panorama | `type=config` `action=get` (candidate) and `action=show` (running) on one device group's pre or post security rules | read | script |
| P4 | Panorama | `request config-lock add` and `remove` for one device group | lock | script |
| P5 | Panorama | `action=set` on one rule: `<disabled>yes</disabled>` and its description | write | script |
| P6 | Panorama | `action=set` on one rule: `<disabled>no</disabled>` and its old description | write | new |
| P7 | Panorama | `action=delete` on one rule by its exact path | write | old script |
| P8 | Panorama | `action=set` of the stored rule and `action=move` to its old place | write | new |
| P9 | Panorama | `type=commit` `action=partial`, own account and one device group | write | script, without the device group |
| C1 | Check Point | `login` with domain and session name, `logout` | session | script |
| C2 | Check Point | `show-access-rule`, `show-access-rulebase`, `show-package`, `show-task` | read | script |
| C3 | Check Point | `set-access-rule` with `enabled` false and the comment | write | script |
| C4 | Check Point | `set-access-rule` with `enabled` true and the old comment | write | new |
| C5 | Check Point | `delete-access-rule` by layer and rule UID | write | old script |
| C6 | Check Point | `add-access-rule` from the stored copy | write | new |
| C7 | Check Point | `publish`, `discard` | write | script |

The exact form of every request is section 7 of `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md`.

### Approved lines

| Lines | Product Owner's answer (poll, 2026-12-26) | Limit |
|---|---|---|
| P1, P2, P3, P4 | "Hepsi ok" | first used in the first real test |
| P5, P6, P7, P8 | all four ticked | one rule per request; first only on three rules made for the test that match no traffic; every later step (10, 100, 500 rules) is asked again |
| P9 | "Onaylıyorum" | own account and one device group; the device-group limit is measured on the test rules |
| C1, C2 | all ticked | first used in the first real test |
| C3, C4, C5, C6 | all four ticked | one rule per request; first only on three rules made for the test that match no traffic; every later step is asked again |
| C7 | "Onaylıyorum" | `discard` only for our own session |

The stop of all manager reads of 2026-12-26 stays in force: none of these lines is sent to a manager before the Product Owner
lifts it or names the test.

### Amendment 2026-12-27: server lock open, first trial

Product Owner, 2026-12-27 (poll): "artık ürün execution moduna geçiyor tabiki yapacaksın. Gerekli onaylar ok bende" and, for the
first trial, "ikisi de hazır olsun". The change program is installed and lock 1 of contract section 3
(`NEXUS_RULE_CHANGE_ENABLED`) is open in `ui2-change` and the service. The other switches and permissions of section 3, the
accepted certificate and the approval of every job stay as they are and are set by a security administrator on the screen. The
limits of the approved lines stay: first three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules
are asked again; install and push stay prohibited.
