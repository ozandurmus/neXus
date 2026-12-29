# PO Decision Record — 2026-12-29 — The load balancer as a stop in the path; the F5 answers are read in full

## Status

**RATIFIED -- PO APPROVED 2026-12-29** (chat, the answers below). It freezes sections 1 and 2 (stage 1) of
`LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md`; its section 3 (stage 2) stays DRAFT. It amends sections 3, 4 and 5 of
`PATH_ANALYSIS_DESIGN.md` (FROZEN) and sections 3 and 5 of `F5_REGULAR_READ_CONTRACT_2026_12_25.md` (FROZEN) for load
balancers only.

## Questions and answers

The F5 part of the contract was put to the Product Owner in plain words (translated):

- read more out of the answers we already get; no new command;
- the load balancer is shown as a stop, and the firewalls alone decide;
- a visible note says that the F5's own packet filter and its separate address translations are not read;
- two devices with one address are answered only when both give the same result;
- it comes switched off, and the Product Owner decides on the measured result.

Answer (verbatim): "Evet, başlat" ("Yes, start").

On the two questions that were meant for the network team, verbatim: "network ekibine niye soru soruyoruz cihazdan
istediğini alamıyo musun ?" ("Why do we ask the network team, can you not get what you want from the device?") and "bir
zahmet configden oku kadeşim usesourceIP'yi" ("Please read 'use source IP' from the configuration").

## What follows

1. No question goes to the network team.
2. Check K1 (one screen of one F5 unit) is replaced by the live data (143 units, 10,279 virtual servers, counted
   2026-12-29) and the omission rule of `list`: an absent `source-address-translation` is `none` (documented default), an
   absent `policies` is "none attached" (no default is stated; the omission rule is the reason).
3. The Citrix question is answered from the stored settings: contract rule C2 (Layer 3 mode on, "use source IP" on: a packet
   no virtual server or service covers is passed on, sender and destination unchanged, with caveats).

## Not approved

`list ltm snat`, `list ltm nat`, any Citrix read of RNAT, policy routes or ACLs, and any other new command, gate row,
frequency or command context. They stay open questions (contract section 7). Applying the documented default of an absent
`ip-protocol` was not part of this decision.
