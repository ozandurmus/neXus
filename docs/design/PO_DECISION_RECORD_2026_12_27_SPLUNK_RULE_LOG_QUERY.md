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
6. **Check Point first.** Palo Alto follows after its Splunk fields are measured. Amended the same day: the Product Owner
   gave the working Palo Alto search (`index=paloalto_fw sourcetype=pan:traffic`, fields `src`, `dest`, `dest_port`,
   `transport`, `rule`, `action`) and decided "Rule adına göre gideceğiz": a Palo Alto rule is asked by its name. A name is not
   an identity, so the panel says that another rule with the same name on another firewall is in the answer too.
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

## Part 2: the free query field (PO, 2026-12-27, first priority)

The PO's words in chat, in Turkish:

> "Sifre user girilecek yer, sonrasinda en guzelinden random sorgu girilebilecek bir alan. Ve sonrasinda bunu statik hale
> getiririz ise yarayacak sekilde, sonra direk bunu narrow down kismina entegre edecek yol."

In English: "A place to enter the password and user, then a good field where any query can be typed. Later we make it
static in a useful form, then the way to put it straight into the narrow-down part."

This adds to decision 1: besides the fixed search of the narrowing panel, a person may write a search. It replaces "no search
text comes from the browser" for this screen only. Saved searches and the narrowing panel come later.

- **Who.** `security_admin` only, on every route (`splunk_search`). AIView is refused; a masked session asks nothing.
- **Where.** Reports > "Splunk search". A period (last 24 hours, 7, 31, 93 days, or from/to) is sent with the job; an
  `earliest`/`latest` written in the search replaces it, and the screen says so.
- **Read only: a closed command list.** Splunk's REST interface runs commands that write, delete or send without asking, so
  the server reads the search first and starts only: search, where, regex, rex, eval, fields, table, rename, stats,
  eventstats, streamstats, timechart, chart, bin, bucket, dedup, sort, head, tail, reverse, top, rare, fillnull, filldown,
  makemv, mvexpand, mvcombine, spath, convert, tstats, transaction, iplocation, untable, xyseries, transpose, addtotals,
  append, appendpipe, join, format, return, metadata, fieldsummary, eventcount, inputlookup, lookup. Subsearches are read the
  same way. Refused: any other command, a macro, `savedsearch=`/`savedsplunk=`, text that can be read two ways (a pipe,
  bracket or quote between single quotes; a backslash before them outside double quotes). Comments are cut out before
  sending. Nothing is sent for a refused search. The list is in `SplunkSearchGuard`.
- **Subsearch text.** The output of a subsearch outside `append`, `join` and `appendpipe` becomes text of the outer search.
  There `return $field`, `format` with arguments, a field named `search` or `query`, `transpose`, `xyseries`, `untable`,
  unquoted braces and a wildcard rename are refused.
- **The job.** `SplunkSearchJob` creates, watches, reads (CSV in pages) and deletes one job; the narrowing lane uses it.
- **Bounds.** One running search per person, two in all, 15 minutes, 500,000 rows, 100 MB. Rows stay in the service's
  memory for at most 10 minutes, one result per person (all held results together at most 200 MB of CSV, the oldest is
  dropped first), never in the database, a log or an audit row.
- **Audit.** One row before a search is sent and one with its end (a refused search: one row): who, when, the period, the
  length of the search and the result with its row count. Not the text.

### Not proven for part 2 (UNKNOWN)

- Only the v2 results path is confirmed from the vendor page. The job create, status, delete, their JSON fields
  (`sid`, `dispatchState`, `isDone`, `isFailed`, `isFinalized`, `resultCount`, `messages`), `max_count`, `auto_cancel`,
  `timeout` and the CSV shape are from general knowledge. The number of rows read is compared with `resultCount`; a difference
  is shown.
- Whether `resultCount` of a search without a transforming command counts every matching event.
- Whether Splunk reads a pipe in a subsearch's output as a command, and whether a macro between double quotes stays text.
- A field already named `search` or `query` in the data or a lookup cannot be seen when the search is read. Splunk's own
  `delete` needs a capability (`can_delete`) that the token's role should not hold.

## Amendment 2026-12-27: several certificates

Measured on the first real question: the Splunk name is a load balancer, and at least four servers behind it each show a
certificate of their own. With one accepted certificate per address the connection stopped whenever another server answered.

PO, 2026-12-27: "Sertifikaların hepsini kabul et" (accept all of the certificates). Therefore:

- The Splunk address may hold several accepted certificates (V473). Each one is still shown to a Security Admin with its
  subject, issuer, date and fingerprint and accepted one by one; none is accepted by itself.
- The token is sent only to a server that shows one of the accepted certificates.
- Every other endpoint keeps one accepted certificate.
- Known gap: an accepted certificate cannot be withdrawn on the screen.
