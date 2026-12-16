#!/bin/sh
# Etapa-3 OPERATOR campaign: paired direct/A/C/D-miss under REAL netem
# Gilbert-Elliott burst loss + asymmetric jitter, AEAD on, plus the Rust
# arm B build/run. Dry-run by default; --apply executes on ONE operator
# host (root + CAP_NET_ADMIN + sch_netem + cargo). Single-host netem is
# NOT a two-host WAN: no NIC/WAN path, tbf shared both directions on lo,
# jitter applied on lo egress both ways (asymmetry approximated by
# shaping only the sender->receiver veth in the two-host variant).
#
# Two-host WAN (the real Gate A/B evidence) additionally needs, and is
# blocked without Lucas authorizing hosts/cost/public deploy:
#   1. two hosts with mutual UDP reachability (no NAT-only endpoints);
#   2. split sender/receiver mode in wan_harness (today one process,
#      loopback-bound) -- or run sender on host1, receiver+proxy on
#      host2 once that mode exists;
#   3. tc netem on the WAN-facing interface of each host:
#        tc qdisc add dev $IF root netem delay ${HALF}ms ${JIT}ms \
#          loss gemodel ${GE_P}% ${GE_R}% 90% 0.1%
#      (gemodel p r 1-h 1-k; asymmetric jitter = different JIT per host)
#   4. arms interleaved direct/A/C/D-miss, same seeds, reps>=5, cache
#      hit/miss reported separately, verify_fail must stay 0.
# PIR stays control/discovery only; 1-hop bulk is not anonymous.
#
# Usage: ./wan_ablation_operator.sh [--apply] [RATE_MBPS RTT_MS REPS]
set -eu
APPLY=0
if [ "${1:-}" = "--apply" ]; then APPLY=1; shift; fi
RATE="${1:-100}"; RTT="${2:-50}"; REPS="${3:-3}"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# GE defaults match wan_ablation.py cell 1 (mean loss ~8.3%):
GE_P="${GE_P:-2}"; GE_R="${GE_R:-20}"; JIT_F="${JIT_F:-8}"; JIT_R="${JIT_R:-2}"
echo "# paired netem GE ablation rate=${RATE}Mb/s rtt=${RTT}ms reps=${REPS} apply=${APPLY}"
echo "# GE p=${GE_P}% r=${GE_R}% loss-bad=90% loss-good=0.1%; jitter fwd=${JIT_F}ms rev=${JIT_R}ms (lo: both ways)"
echo "# arms: direct(hops0) A(hops3) C(disc+1hop) D-miss(disc+miss+1hop); D-hit is local, run wan_ablation.py"
if [ "$APPLY" = 1 ]; then
  command -v cargo >/dev/null 2>&1 && (cd "$HERE/rust" && cargo build --release) \
    || echo "# B rust: cargo absent on this host, B NOT_RUN"
fi
rep=0
while [ "$rep" -lt "$REPS" ]; do
  for spec in "direct 0 0" "A 3 0" "C 1 25" "D-miss 1 25"; do
    set -- $spec; arm="$1"; hops="$2"; disc="$3"
    echo "# rep=${rep} arm=${arm} hops=${hops} discovery_ms=${disc}"
    if [ "$APPLY" = 1 ]; then
      LOSS_MODEL=ge GE_P="$GE_P" GE_R="$GE_R" JIT_MS="$JIT_F" \
        DISCOVERY_MS="$disc" sh "$HERE/netem_operator.sh" --apply \
        "$RATE" "$RTT" 0 "$hops" recovery
    else
      LOSS_MODEL=ge GE_P="$GE_P" GE_R="$GE_R" JIT_MS="$JIT_F" \
        DISCOVERY_MS="$disc" sh "$HERE/netem_operator.sh" \
        "$RATE" "$RTT" 0 "$hops" recovery
    fi
  done
  rep=$((rep + 1))
done
if [ "$APPLY" = 0 ]; then echo "# dry-run only; re-run with --apply on an operator host"; fi
