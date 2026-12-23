# PO decision record -- 2026-12-23: labels for firewalls and policies

## Status

RATIFIED -- PO APPROVED 2026-12-23. PO answers given in chat on 2026-12-23 and recorded by the engineering session.

## Context

The PO wants to classify firewalls and policies so that a question like "look at this on the app firewalls" is one
filter. The PO put labels first ("Önce etiketler"); the Zone Matrix content comes after them.

## Decisions

1. **Several labels** can be given to one firewall and to one policy ("birden fazla etiket de atayabiliriz").
2. **Two groups with these values:**
   - Purpose: Internet, DMZ, App, DB, MF (mainframe), Intranet, Partner, Management.
   - Environment: Production, Test/ODM, Disaster site.
3. **Groups and labels are added and removed on screen** ("Görev ve Etiket ekleme çıkarma yapabileyim").
4. **Overwatch suggests from names; a person approves in bulk.**
5. **Insights, risky rules, rule search and reports can be filtered by label.** Labels come first; that filtering follows.
6. **Who sees and changes labels:** `security_admin` edits and the operator reads. AIView reads labels with masked names
   and never the name part that led to a suggestion.

## What a label is, and what it is not

A label is an operator's classification. It is never evidence, and never an identity or authorization input. It never
places an address in a Zone Matrix zone: zones stay IP blocks (`ZONE_MATRIX_CONTRACT.md`).

## Purpose labels and Zone Matrix zone roles (information only)

The roles are those of `ZONE_MATRIX_CONTRACT.md` section 6.1. This table is a reading aid. Nothing is derived from it:
no label sets a zone, a role or a rule of the matrix.

| Purpose label | Nearest zone role |
|---|---|
| Internet | `INTERNET_UNTRUSTED` |
| DMZ | `DMZ` |
| App | `APPLICATION` |
| DB | `DATABASE` |
| MF | none |
| Intranet | `USER` |
| Partner | `PARTNER` |
| Management | `MANAGEMENT` |

The role `NON_PRODUCTION` is nearest to the Environment label Test/ODM, not to a Purpose label.
