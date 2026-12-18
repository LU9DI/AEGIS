# Witness checkpoint guard (opt-in, experiment)

Decision-only guard against split-view/equivocation of a directory or log
checkpoint stream. Default `off` is exact legacy behaviour (accept all, no
validation, no state). No wiring into sender/RACK/TLP/framing/`pir_rpc`, no
wire format, no I/O, no cryptography in the guard: the caller verifies
witness signatures over exactly `(epoch, tree_size, root_hash)` and asserts
that per call (`authenticated_signatures=True`); enabling the guard and
resetting a latched fork both require authenticated control, fail-closed.

When on, a checkpoint is accepted only if at least `quorum` distinct
operator-listed witnesses cosigned it (duplicates and unlisted ids never
count), it is inside the freshness window, and it does not conflict with
the accepted anchor. A quorum-backed conflict (same `tree_size`, different
`root_hash`, or any epoch/size regression) latches a fork alarm: everything
refuses until an authenticated operator reset. A conflicting claim without
quorum is merely refused and does not latch, so an attacker cannot DoS the
stream by shouting "fork" alone.

Limits, honestly: the guard consumes the caller's boolean about signature
verification, so without real verification wired in it is policy, not
proof. Quorum trades availability for equivocation resistance — witnesses
offline or compromised both shrink the honest cosigner pool, and `k`
colluding/compromised witnesses defeat it by construction. Witness
selection, key distribution/rotation, consistency proofs between tree
sizes, and gossip between clients are out of scope. Seeded emulation only;
no WAN, anonymity, or ZK claim.
