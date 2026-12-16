#!/bin/sh
# Paired real-netem campaign for ONE operator host: direct(hops=0) /
# C(1-hop) / B(3-hop), interleaved reps with rotating arm order, via
# netem_operator.sh (throwaway netns, tbf+netem, torn down per run).
#
# This is real netem on a single host, NOT a two-host WAN measurement:
# no NIC/WAN path, tbf rate shared both directions on lo. A two-host
# WAN run additionally needs (a) two operator hosts with UDP
# reachability and (b) a split sender/receiver mode in wan_harness
# (today sender+receiver are one process bound to loopback) -- both
# are open blockers, see docs/WAN-NETEM-HARNESS-95.md correction.
# PIR stays control/discovery only; bulk here is the encrypted data
# plane (nested AES-256-GCM, full tag verify); cache hit is never
# averaged in; 1-hop bulk is not anonymous.
#
# Default DRY-RUN (prints every command). --apply executes.
# Usage: ./wan_paired_operator.sh [--apply] RATE_MBPS RTT_MS LOSS_PCT [REPS] [MODE]
# Example (the still-noisy cell): ./wan_paired_operator.sh --apply 500 150 20 5 recovery
set -eu
APPLY=0
if [ "${1:-}" = "--apply" ]; then APPLY=1; shift; fi
RATE="${1:-100}"; RTT="${2:-50}"; LOSS="${3:-1}"; REPS="${4:-3}"; MODE="${5:-recovery}"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
echo "# paired netem campaign rate=${RATE}Mb/s rtt=${RTT}ms loss=${LOSS}% reps=${REPS} mode=${MODE} apply=${APPLY}"
echo "# arms direct/C/B interleaved, order rotates per rep; label: single-host netem, NOT WAN"
rep=0
while [ "$rep" -lt "$REPS" ]; do
  case $((rep % 3)) in
    0) ARMS="0 1 3" ;;
    1) ARMS="1 3 0" ;;
    *) ARMS="3 0 1" ;;
  esac
  for hops in $ARMS; do
    echo "# rep=${rep} hops=${hops}"
    if [ "$APPLY" = 1 ]; then
      sh "$HERE/netem_operator.sh" --apply "$RATE" "$RTT" "$LOSS" "$hops" "$MODE"
    else
      sh "$HERE/netem_operator.sh" "$RATE" "$RTT" "$LOSS" "$hops" "$MODE"
    fi
  done
  rep=$((rep + 1))
done
if [ "$APPLY" = 0 ]; then echo "# dry-run only; re-run with --apply on an operator host (root + CAP_NET_ADMIN + sch_netem)"; fi
