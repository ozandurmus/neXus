# PO decision record -- 2026-12-27: Splunk query for the traffic of one rule

## Status

RATIFIED -- PO APPROVED 2026-12-27. PO words given in chat and recorded by the engineering session.

## Context

The traffic logs of the estate are in Splunk. The PO wrote in chat, in Turkish:

> "Simdi, elimde splunk user ve token bilgisi var. Bunu nereye girecegim. Acilinden narrow down from log kisminin yanina
> splunktan bu UID, bu ID name sorgula tarzi bir feature gerekiyor"

In English: "Now I have the Splunk user and token information. Where do I enter it? Urgently, next to the 'narrow down from
log' part, a feature is needed that asks Splunk for this UID, this ID name."

## Decisions

1. **One fixed, read-only search per press of a button.** A person asks Splunk for the traffic of one rule from the "Narrow
   this rule from a log" panel. The search text is fixed in the product; no search text comes from the browser.
2. **Who may ask.** A person who may upload a log for that policy.
3. **Rows are not stored.** What Splunk returns is used to answer and is not kept.
4. **No schedule.** Nothing asks Splunk on its own.
5. **The token is in the credential store.** It is write-only: no answer, log, error or audit row holds it.
6. **Check Point first.** Palo Alto follows after its Splunk fields are measured.
7. **AIView may neither see the settings nor ask.**

## What this replaces

For this purpose only, decision D2 ("No Splunk pull") of
`docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` is replaced. The daily upload of that draft and its
"no Splunk pull" for the ledger are otherwise unchanged.

## Part 1: the connection

- **Settings card** "Splunk integration" (Administration > Notifications and logging), `security_admin` only: address
  (`https://server[:port]`, default port 8089, the management port), the user name the token belongs to (a label), the token,
  the index and source type of the Check Point logs (defaults `checkpoint` and `cp_log`; letters, digits, `_ - : .` only) and
  an on/off switch (default off). A token of the HTTP Event Collector only sends data in and does not work here.
- **Certificate.** The pinned certificate of the Tufin card: it is shown, a person accepts it once, and no token is sent
  before that. A changed certificate is refused until accepted.
- **Test connection.** One `GET /services/authentication/current-context?output_mode=json` with
  `Authorization: Bearer <token>`. No redirect, no proxy. A refused token (401) is sent once and not again until a token is
  saved again. TLS 1.3 or 1.2.
- **Storage.** One settings row (`splunk_setting`, V471); the token is an API password credential the card owns. A connection
  test or change is an audit row, without address, user name or token.

## Not proven (UNKNOWN)

None of the following has been measured on the real Splunk server; it comes from general knowledge:

- the test path, and that its JSON answer names the user at `entry[0].content.username`;
- that a valid search token is accepted as `Bearer` on the management port and a wrong one is answered with 401;
- the TLS versions the management port offers;
- whether the network path from the service to port 8089 is open.

Every answer of another shape is reported as "unexpected answer", never as working. The search of part 2 and the Splunk
fields it reads are not proven either.
