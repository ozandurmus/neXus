# PO Decision Record — 2026-12-28 — Paths: a firewall of the passive site does not count beside the main site

## Status

**RATIFIED -- PO APPROVED 2026-12-28** (chat, the answer below). It amends section 4 of `PATH_ANALYSIS_DESIGN.md`
(FROZEN) for the choice between holders of one address and between candidates for the start, for this one rule and no
other.

## Question and answer

Question to the Product Owner (verbatim): "ODM firewall'ları normalde yedekte mi bekliyor, trafik mi taşıyor?"
("Do the ODM firewalls normally wait as standby, or do they carry traffic?").

Answer (verbatim): "ODM firewallar pasif ortamda açık duruyor. Onlara produn politikalarını gönderiyoruz." ("The ODM
firewalls stand switched on in the passive environment. We send them the policies of production.")

ODM is the common Turkish short form for the disaster recovery centre.

## Measured, 2026-12-28 (counts only)

79 of 213 paths stopped with `FABRIC_REDIRECT_BINDING_AMBIGUOUS`: each measured redirect address is held by a firewall
of the main site and by its twin at the passive site, both interfaces up. Stored data cannot tell which one carries
traffic. 59 more stopped with `NEXT_HOP_AMBIGUOUS`; the same cause is likely there and is not proven.

## Rule

1. A setting, `ui2.topology.passive-site-name-parts` (default `odm`, comma separated, empty switches the rule off),
   holds the name parts that mark a unit of the passive site. A unit is of the passive site only when **every** member's
   name has one of them as a whole part (split at anything that is not a letter or a digit, case ignored). A part inside
   a longer word does not count. The estate labels are not used: a label is never evidence.
2. Where one address is held by several units (a redirect address, a next hop) and at least one holder is not of the
   passive site, the passive holders are left out. Today's rules then run unchanged: one left is used, several left stay
   ambiguous. When only passive units hold the address, nothing is left out.
3. The same for the start of a path and of its reply: when the candidates are of both sites, the passive ones are left
   out. A fabric without a route is set aside first (record of 2026-12-26), then this rule runs on what remains.
4. A walk that is on a passive unit, or has crossed one, is not changed. The rule chooses between holders; it never
   removes a unit from the map, and the map is drawn as before.
5. An address that is disputed (no single proven holder) only because of a passive unit's claim goes to the one active
   holder of the other units.
6. An ACI fabric does not join a network on which one address is held twice. When it stayed apart only because of a
   passive unit, a path walks between the fabric and the main-site firewalls on that network all the same; without this a
   redirect would reach the main firewall and could not come back. The map keeps the networks as they were.
7. This is a statement of the Product Owner and not evidence. Every hop or answer where a unit was left out carries the
   assumption `PASSIVE_SITE_HOLDER_LEFT_OUT`, in words: "the passive site's firewall also holds this address; it is
   taken as carrying no traffic". The reason code names no unit.

## What it does not cover

- A failover to the passive site. The statement is then false: **the setting must be emptied** (or changed) by whoever
  performs the failover. Overwatch does not detect it.
- A unit whose name does not carry the part, or a cluster with one member whose name lacks it: not passive.
- Proof of which unit forwards. Nothing here is corroborated by a device read.
