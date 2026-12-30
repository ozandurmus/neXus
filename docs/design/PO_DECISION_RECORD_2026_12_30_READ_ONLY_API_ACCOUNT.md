# PO Decision Record — 2026-12-30 — A read-only API account for other systems

## Status

**RATIFIED -- PO APPROVED 2026-12-30** (chat, the words below), for the scope below only. The contract
`READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md` is `FROZEN` since 2026-12-30, after the Fable review he asked for;
code follows it lane by lane. His answers to its
questions came the same day at 14:20 and are recorded below.

## His words

The question: "Sadece read-only bizim overwatcha ve DB'ye bağlanıp network vs bilgileri çekebilecek bir account altyapısı
hazırlayabilir miyiz ?" ("Can we prepare an account infrastructure that can connect to our Overwatch and the DB, read-only,
and fetch network and similar information?")

The answer to the proposal below: "Evet, API ile başla" ("Yes, start with the API").

## What he approved

A service account that

1. can only read network, route, device and policy data;
2. works with a key and no password;
3. accepts read requests only, changes nothing and starts no device job;
4. works only from server addresses he allows;
5. has a key that expires and can be revoked;
6. writes every use to the audit log;
7. ships switched off.

He chooses the allowed addresses and whether real or masked names are shown (see his answers below).

## What he did not approve

- A database account. It stays a later, separate question; nothing here prepares one.
- Any code, migration, open port or deployment change. They follow the frozen contract.
- Any device command, any write, and any use of real names before he has chosen it.

## His answers to the contract (2026-12-30 14:20)

"saatte bir kayıt derken? Daha fazla istek gelebilir. Anahtarın 90 günlük olması süreci zorlaştırabilir ilk etapta 6 ay.
Logların detayı güzel olur. Giriş ayarı direk değiştirilebilir sorun yok. IP verebilirim. Sonraki Adımlar > Hızlıca
mimariyi fable üzerinden bağlayalım ve geliştirmeye geçelim"

("What do you mean, one record per hour? More requests may come. A key of 90 days can make the process harder; 6 months at
first. Detailed logs would be good. The entry setting can be changed directly, no problem. I can give the IP. Next steps >
let us quickly settle the architecture through Fable and move to development.")

1. **Key**: valid 6 months at first (180 days).
2. **Records**: every request is recorded in detail, not one line per hour. The audit log keeps management actions and the
   first use of a key from an address.
3. **Limits**: more requests may come, so the limits are settings per account and not tight; a limit never switches an
   account off.
4. **Entry point of the server**: may be changed directly, no window outside business hours. The API still stays off until it
   is measured that Overwatch sees the real address of a caller.
5. **Addresses**: he names them; they go into the product, never into the repository. Real or masked names is asked when the
   first account is opened; masked is the default.
6. **Next**: review by Fable, freeze, then development. No further question unless a finding contradicts a decision above.

## What followed the same day

Fable reviewed the contract (`READ_ONLY_API_ACCOUNT_FABLE_REVIEW_2026_12_30.md`): two blockers and nine recommendations, none
against a decision above. What holds was applied and the contract was frozen. Two effects he may want to know:

- Facts about credentials, jobs and backups that Overwatch shows beside a device are left out of the API answers, because he
  approved network, route, device and policy data only.
- One account at its starting limit, day and night for 180 days, would fill about 78 GB of records. A notification
  goes out at 10 GB; the time records are kept is a setting.
