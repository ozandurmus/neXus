# TDB-P1: IP search fails in a parallel plan (parallel-safe SQL function starts a subtransaction)

status: planned · target: 

Fixed on main by commit fe490e643: migration V434 replaces search_inet without an EXCEPTION block, so it runs in a parallel plan. Verified in the code 2026-12-27.
