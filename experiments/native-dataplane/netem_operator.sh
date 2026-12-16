#!/bin/sh
# Real-netem campaign for an OPERATOR host (root + CAP_NET_ADMIN + sch_netem).
# NOT run in the Muse VM: there `tc qdisc add ... netem` fails with
# "Specified qdisc kind is unknown" (no sch_netem) and IP UDP sendto is
# EPERM, so in-VM numbers use the labelled userspace proxy instead.
#
# Default is DRY-RUN (prints commands). --apply creates a throwaway netns,
# shapes its lo with tbf+netem, runs wan_harness --impair=off
# --transport=udp inside it, and tears the netns down (trap). It never
# touches host interfaces. Delay is RTT/2 per direction (lo egress is
# traversed both ways); tbf rate is shared by both directions on lo,
# which is a known limitation vs a two-host/veth setup -- record it.
#
# Usage: ./netem_operator.sh [--apply] RATE_MBPS RTT_MS LOSS_PCT HOPS MODE
set -eu
APPLY=0
if [ "${1:-}" = "--apply" ]; then APPLY=1; shift; fi
RATE="${1:-100}"; RTT="${2:-50}"; LOSS="${3:-1}"; HOPS="${4:-1}"; MODE="${5:-recovery}"
HALF=$(awk "BEGIN{print $RTT/2}")
NS="aegis-netem-$$"
BIN="${WAN_HARNESS:-./wan_harness}"
BYTES=$(awk "BEGIN{b=$RATE*1000000/8*2; if(b<2097152)b=2097152; if(b>67108864)b=67108864; printf \"%d\", b}")

run() { echo "+ $*"; if [ "$APPLY" = 1 ]; then "$@"; fi; }

if [ "$APPLY" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "need root/CAP_NET_ADMIN" >&2; exit 1; }
  [ -x "$BIN" ] || { echo "build first: cc -O2 -o wan_harness wan_harness.c -lcrypto -lpthread -lm" >&2; exit 1; }
  trap 'ip netns del "$NS" 2>/dev/null || true' EXIT INT TERM
fi
run ip netns add "$NS"
run ip netns exec "$NS" ip link set lo up
run ip netns exec "$NS" tc qdisc add dev lo root handle 1: tbf rate "${RATE}mbit" burst 64kb latency 400ms
if [ "${LOSS_MODEL:-bernoulli}" = "ge" ]; then
  # Gilbert-Elliott burst loss: gemodel p r 1-h 1-k (percent)
  run ip netns exec "$NS" tc qdisc add dev lo parent 1:1 handle 10: netem \
    delay "${HALF}ms" "${JIT_MS:-0}ms" \
    loss gemodel "${GE_P:-2}%" "${GE_R:-20}%" 90% 0.1%
else
  run ip netns exec "$NS" tc qdisc add dev lo parent 1:1 handle 10: netem \
    delay "${HALF}ms" "${JIT_MS:-0}ms" loss "${LOSS}%"
fi
run ip netns exec "$NS" tc qdisc show dev lo
run ip netns exec "$NS" "$BIN" --impair=off --transport=udp \
  --rate-mbps="$RATE" --rtt-ms="$RTT" --loss-pct="$LOSS" \
  --hops="$HOPS" --mode="$MODE" --bytes="$BYTES" \
  --discovery-ms="${DISCOVERY_MS:-0}"
if [ "$APPLY" = 0 ]; then echo "dry-run only; re-run with --apply on an operator host"; fi
