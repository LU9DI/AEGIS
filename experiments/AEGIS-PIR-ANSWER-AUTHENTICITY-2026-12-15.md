# Answer authenticity for standing backup-swap+cache — pre-registered

Date: 2026-12-15. Standing: single-sided backup-swap hints,
down 8/total 8.5, cache+dummy opt-in wrapper, 95% FAILED.
Gap: `finish_query` trusts bucket XORs. One flipped bit in a
real bucket returns a wrong record, the cache wrapper stores
it, and the promoted hint parity is poisoned with the wrong
record — every later use of that hint is wrong, undetected.
The salted-hash record-authenticity prototype PASSed in bench
only (4501b63, AEGIS-PIR-HINT-LEAKAGE-ZK) and was never
integrated. Adversary: any server (or MITM absent transport
auth) returning wrong bucket bytes; Byzantine consensus and
ZK parity stay separate baseline items — this is verifiable
retrieval, NOT ZK parity, no per-server attribution, DoS by
garbage still possible (detected, fail closed). No model/
metric/default change; opt-in flag, nothing adopted.

## Pre-registration (before implementing/measuring)

Design: `BackupSwapHintClient(..., authenticate_answers=False)`;
when on, client stores SHA256(dom||index_be64||record) per
record (32 B/record, priced in `state_bytes`), verifies the
recovered record in `finish_query` BEFORE burning the hint /
promoting a backup, constant-time compare. Mismatch raises
`AnswerAuthenticityError` with zero state mutation (hint,
backups, pos, parity, queries untouched). `apply_update`
with authentication on first checks `old` against the stored
hash (mismatch: raise, no mutation), then rehashes `new`;
the update channel itself must be authenticated by the
caller (epoch root/freshness = consensus, out of scope).
Hash list confirms guesses for low-entropy records; records
must carry in-payload salt/entropy as in 4501b63. Cache
wrapper: a finish error must clear the pending slot (today
it wedges the wrapper forever) and must not cache/serve.

PASS iff all, tests + bench, flag-off behavior unchanged:
1. Honest exact, 0 false rejects; state delta exactly
   32*N bytes; down/total unchanged 8/8.5.
2. Single-bit flip in any server's REAL bucket detected
   100%; flip in JUNK bucket harmless (record exact, no
   reject — junk bytes carry no semantics); wrong-record
   substitution detected.
3. On detection: backups/pos/parity/queries byte-identical
   to before; a subsequent honest finish of the same pending
   succeeds exact (state semantics only — retrying a sent
   query is a caller privacy policy, not endorsed here).
4. Cache: tampered real slot raises, nothing cached, next
   slot works; tampered dummy slot raises (cached record
   NOT served on unauthenticated slot), pending cleared,
   next slot works.
5. Update: wrong `old` rejected without mutation; correct
   update then queries return new bytes exact (real+dummy).
6. Bench (fixture N=10,000x1KiB C=100 H=2,000 B=Q=20,000
   single-sided + cache2048, Zipf alpha1.2, 2 seeds):
   honest completion/miss/recovery bars as ba37c2c
   (completion>=99.9%, miss<=0.1%, recovery<=1%, exact);
   tamper injection 1% of slots (random server real-bucket
   bit flip): detection 100% of injected, 0 wrong records
   returned/cached, post-tamper honest slots exact (no
   poisoned hint/cache cascade); verify overhead reported
   ms/q vs same-run flag-off control, no latency claim.
95% FAILED unchanged either way; adoption/default-on and
ZK-parity substitution remain Lucas decisions.

## Result (pre-reg 2ce0bbe, bench_hint_answer_authenticity.py)

PASS all bars. Tests 7 new OK (real-bucket flip all 4
servers detected, zero mutation snapshot-identical, honest
re-finish exact; junk flip harmless; cache real/dummy
tamper not cached/served, pending cleared; wrong-old
update rejected, correct update exact real+dummy; flag-off
legacy undetected). Bench 6 runs: honest auth completion
99.97-100%, miss 0-1/20k, recovery 0.0 both views, exact,
state 25.827 vs 25.521 MiB flag-off (+0.305 = 32B/rec),
down/total 8/8.5; tamper 1% injected 198+210, detected
408/408, wrong returned 0, cache poisoned 0, post-tamper
honest slots exact (no cascade), backups_left = injected
count (detected slot burns nothing). Online ms/q auth
0.39-0.42 vs flag-off 0.40-0.44 same run — overhead below
host noise, no latency claim. NOT adopted/default-on;
ZK parity/attribution/freshness-root remain open Lucas
items; 95% FAILED unchanged.
