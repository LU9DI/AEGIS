# External consult (Gemini/Claude) — ready to send, NOT sent

Status 2026-12-15: GPT consulted via Holy-Of-Holies Issue #8
HOF-20261215-12 (comment 7752793666), reply pending at slice
end. Gemini/Claude consultation needs the main agent's live
browser route (generic subagent has none). Query below is
self-contained, no ownership/personal data.

---
We research multi-server information-theoretic PIR and need
NEW speed mechanisms. Setup: N=10,000 records x1KiB, C=100
chunks, 4 non-colluding servers, XOR answers, client-side
preprocessing hints (one-time hints + backup-swap promotion,
download 8 records/query via unlabeled real/junk buckets,
state ~25.5MiB, epoch 20,000 queries), answer cache+dummy
fixes skewed targets. Measured: multi-query link+diff target
recovery 0.0 (joint IT privacy unproven); pipelined latency
vs direct p50 ~0.98 / p95 ~0.91 at 20ms RTT, worse at lower
RTT; goal is >=95% of direct-retrieval speed on the same
surface, currently FAILED. Non-negotiable: 4 servers, XOR,
ZK proof of answer parity obligation, no weakening
non-collusion (threshold-1 constructions rejected), no
metric redefinition.
Already evaluated (revisit only with new mechanism):
QUIC/MASQUE/OHTTP transport, preprocessing/hints, batching/
pipelining, sharding/GPU, Piano, aggregator, cache/prefetch,
labeled buckets (download 4, leaks chunk), mPPRS puncturing.
Questions:
1. New mechanisms cutting online latency/bytes toward 95%
   of direct, preserving the above? Per mechanism: idea,
   why it beats the download-8 / 1-RTT floor, privacy
   argument incl. multi-query, cost accounting (state,
   offline, bytes, server CPU), smallest falsifiable
   prototype with a pre-registered bar vs same-transport
   direct baseline.
2. Proof idea or concrete unmeasured attack for joint
   multi-query privacy of backup-swap hints + dummy queries.
3. PQ-compatible ZK parity proof with per-query prover cost
   compatible with low-RTT retrieval, or batching/audit
   semantics that does not silently weaken verifiability.
4. If no viable new path: name the binding constraint.
Dense, ranked answers preferred.
---
