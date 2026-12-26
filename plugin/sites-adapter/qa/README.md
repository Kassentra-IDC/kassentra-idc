# C32 isolated hosted D1 verification
This is a one-shot synthetic test worker, **not** the production MCP adapter.
Use only a new owner-private Site with no MCP, device or tunnel bindings.
Copy worker/queue.js and qa/d1-check.mjs into the staging source; use
qa/worker-entry.js as the worker entry (adjust relative import if moving it).
Bundle these three modules; configure D1 DB binding. Apply 0001_stage1b.sql
and qa-schema.sql as distinct migrations (statement-breakpoint separators).
Set KASSENTRA_QA_TOKEN as a runtime secret (64 hex chars); never embed credentials.
POST /qa with official site authorization and X-Kassentra-QA.
The QA guard prevents running against an ordinary adapter database. The
run is one-shot and repeat returns the saved report. No device calls.

2026-12-13: owner-private test Site (retired); source
2747ad900e2c2336d822b0dd5c363c37017129bd; deployment
appgdep_6b1e80aded948191828287657ab5036d succeeded, has_mcp=false.
Local SQLite QA harness PASS (21/21); hosted D1 POST /qa without QA
secret HTTP 401; authenticated POST HTTP 200, passed 21/21, failed [];
repeat HTTP 200 returned identical stored report. Tested SQL concurrency,
lease/START fencing, owner isolation, rotation, cancellation, TTL, and
result durability. This does not validate the bridge reconnect,
client idempotency header propagation, live device identity or revocation.
C26 live site unchanged; no production data. No paid API.
