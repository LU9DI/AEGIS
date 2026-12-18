# PIR TLS session-resumption linkability gate (experiment, opt-in)

Status: local experiment only. Not wired into `pir_rpc`, no default changed,
no WAN/host deployment. Hosts/cost/ZK remain Lucas gates. This document
makes no anonymity, 95%, WAN, or ZK claim (see `docs/NON-CLAIMS.md` NC-1/2).

## Adversary, property, gap

Adversary: passive network observer and/or a single PIR replica (not both
replicas colluding — that already breaks two-server PIR). Property wanted:
one client's PIR retrievals at a replica should not be linkable to each
other by a transport identifier, since the query mask itself is private.

Gap: `pir_rpc` TLS validation covers certificate/hostname checks, a TLS 1.2
floor, distinct replica identities, mTLS admission (queued), and replay
guards — but not session resumption. A default Python/OpenSSL server
context issues TLS 1.3 session tickets (`num_tickets == 2`, lifetime hint
7200 s measured) and accepts PSK resumption. A client that caches a ticket
presents a stable PSK identity in cleartext in the ClientHello
`pre_shared_key` extension, linking its queries over time at that replica.
If replicas ever shared a ticket key/context, the same identity would link
the two shares of one retrieval across replicas. Ticket issuance is also
the prerequisite for 0-RTT early data in stacks that enable it (Python's
server does not accept early data; issuing tickets hands that choice to
the client stack).

The current asyncio PIR client never passes `session=`, so it presents no
PSK today. The exposure is server-side issuance/acceptance toward any
client whose stack caches sessions by default (browsers, most TLS stacks).

## Paired evidence (loopback + exact model, labelled)

Code: `experiments/native-dataplane/pir_tls_resumption_guard.py`, tests in
`test_pir_tls_resumption_guard.py` (15 tests). Live probe = two loopback
connections, second offers the cached session; Python 3.12/OpenSSL 3.0.

| Configuration | Ticket issued | 2nd conn resumed |
|---|---|---|
| TLS 1.3 default | yes (hint 7200 s) | **yes** |
| TLS 1.3 + `num_tickets=0` + `OP_NO_TICKET` | no | no |
| TLS 1.3 + `OP_NO_TICKET` alone | yes (still issued) | no |
| TLS 1.2 + `OP_NO_TICKET` | no | **yes** (session-ID cache) |

Close-order sensitivity (measured): TLS 1.2 session-ID resumption survives
when the server closes after the response and the client offers its cached
session without processing `close_notify`; client-close-first drops it.
Python `ssl` exposes no API to disable the session-ID cache, so the policy
floors at TLS 1.3 rather than depending on close order.

Exact linkability model (identifier only): 50 clients × 20 retrievals,
2 replicas → 9,500 same-client query pairs per replica linked under ticket
reuse vs 0 under no-resumption; 1,000 cross-replica share pairs linked if
a ticket key were shared vs 0. IP/timing/size correlation is out of model
and not claimed away.

## Opt-in guard (this slice)

- `harden_server_context(ctx)`: TLS 1.3 floor + `num_tickets = 0` +
  `OP_NO_TICKET`, then fail-closed validation.
- `validate_no_resumption_server_context(ctx)`: rejects TLS < 1.3 floor,
  any ticket issuance, or missing `OP_NO_TICKET`.
- `require_distinct_client_contexts(ctxs)`: one client context object must
  not be shared across replicas (necessary, not sufficient; the client
  must also never pass a cached `session=`).

## Costs and promotion criteria

Disabling resumption costs a full handshake per query. TLS 1.3 full and
resumed handshakes are both 1-RTT; the delta is certificate bytes and
asymmetric crypto — relevant to the speed goal, so it must be measured on
the target path (not loopback) before any default change. TLS 1.3-only may
exclude old clients; that is an operator decision.

Promotion requires, in order: (1) wiring as an explicit opt-in parameter
in `pir_rpc` server/client context validation, default unchanged;
(2) tests in the repo suite incl. the close-order case; (3) handshake
cost measured on a declared path; (4) operator decision on TLS 1.3 floor.
Until then this stays an experiment with the non-claims above.
