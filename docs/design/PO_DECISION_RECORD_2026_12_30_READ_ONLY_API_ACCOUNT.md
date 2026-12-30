# PO Decision Record — 2026-12-30 — A read-only API account for other systems

## Status

**RATIFIED -- PO APPROVED 2026-12-30** (chat, the words below), for the scope below only. The contract
`READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md` is `DO NOT FREEZE` and waits for his answers; no code before that.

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

He chooses the allowed addresses and whether real or masked names are shown. He is asked that at the contract stage.

## What he did not approve

- A database account. It stays a later, separate question; nothing here prepares one.
- Any code, migration, open port or deployment change. They follow the frozen contract.
- Any device command, any write, and any use of real names before he has chosen it.

## Reported back to him

- Point 6: the contract proposes one audit line per hour, account, address and kind of data, with the exact number of
  reads beside it, instead of one line per read. That is his decision (contract, question 5).
- Point 4: the files do not prove today that Overwatch sees the real address of a caller. The API stays off until that is
  measured (contract, section 4 and question 4).
