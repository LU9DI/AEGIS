# Persistent-congestion guard (opt-in, experiment)

Decision-only guard for the outage/route-shrink class: when ack-eliciting,
in-flight packets sent over a span longer than `threshold_multiplier * PTO`
(default 3x) are all lost with no authenticated ACK in between, ordinary
cwnd halving still leaves a window sized for a path that may no longer
exist. The guard recommends collapsing cwnd to `min_cwnd_packets`
(default 2) exactly once per loss epoch; an authenticated ACK closes the
epoch and re-arms it.

Default `off` is exact legacy behaviour (never recommends, no validation,
no state). Enabling requires `authenticated_control=True` at construction
(fail-closed) and every loss/ACK call requires
`authenticated_feedback=True`; unauthenticated feedback refuses with no
state change and never falls back to legacy silently. The caller asserts
feedback authenticity (e.g. AEAD-verified ACKs); the guard does no I/O and
no cryptography, has no wire format, and is not wired into
sender/RACK/TLP/framing/`pir_rpc`.

Non-evidence losses (not ack-eliciting, not in-flight, or sent at/before
the last ACKed send time) are ignored; a single loss never fires; the span
is order-independent. Malformed numbers raise `ValueError` with state
intact. Not thread-safe; the caller serialises.

Known cost: correlated loss on a still-healthy path (wireless burst,
policer) can span the threshold and trigger a spurious collapse whose
regrowth costs RTTs — see the seeded model in the slice manifest. An
attacker who can drop traffic for >3xPTO can force the collapse, so this
trades burst-into-a-shrunk-path protection against drop-induced
throughput collapse; it is not a WAN/95%/anonymity claim.
