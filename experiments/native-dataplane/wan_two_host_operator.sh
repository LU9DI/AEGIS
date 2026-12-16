#!/bin/sh
# Two-host WAN campaign (the real Gate A/B evidence) -- OPERATOR ONLY.
# Dry-run by default: prints every command, touches nothing, sends no
# traffic. --apply additionally requires AEGIS_WAN_CONFIRM=two-host-authorized
# (Lucas authorizing the two hosts + any cost) and ssh-reachable
# SENDER_HOST / RECEIVER_HOST (RELAY_HOST defaults to RECEIVER_HOST; the
# 1-hop relay then shares the receiver host, recorded as a limitation --
# a separate relay host is the clean anonymity-IP topology: client IP is
# hidden from destination by exactly that 1 hop, which is NOT anonymity
# against the relay itself, NON-CLAIMS unchanged).
#
# Arms, interleaved reps, paired by (cell_id, rep) vs direct, wan-v1 rows:
#   direct  Rust binary hops=0 sender->sink
#   B       Rust hops=3 via 3 relay roles (current topology, Rust engine)
#   C       Rust hops=1 + discovery-ms (PIR control-only, wall-counted)
#   D-miss  Rust hops=1 + discovery-ms + cache=miss
#   D-hit   local cache serve on sender, wire_bulk_bytes=0, SEPARATE
# Impairment is the real WAN path plus optional tc netem on each host's
# WAN interface (NETEM_IF, needs root/CAP_NET_ADMIN + sch_netem there):
# delay RTT/2 + asymmetric jitter + gemodel burst loss. Without NETEM_IF
# the path impairment is whatever the WAN gives -- record it, do not
# label cells with synthetic loss. Gates: wan_arm_contract.py on the
# collected JSONL (A >=95% hit/miss separate, B p50/p95 <=1.05 only if
# lat_measured, C verify_fail=0). Rust TCP rows have lat_measured=false,
# so Gate B stays NOT_RUN until a datagram arm measures rx latency.
#
# Usage:
#   SENDER_HOST=u@h1 RECEIVER_HOST=u@h2 RELAY_HOST=u@h3 \
#     sh wan_two_host_operator.sh [RATE_MBPS RTT_MS REPS]          # dry-run
#   AEGIS_WAN_CONFIRM=two-host-authorized ... --apply 500 150 5
set -eu
APPLY=0
if [ "${1:-}" = "--apply" ]; then APPLY=1; shift; fi
RATE="${1:-100}"; RTT="${2:-50}"; REPS="${3:-5}"
SENDER_HOST="${SENDER_HOST:-}"; RECEIVER_HOST="${RECEIVER_HOST:-}"
RELAY_HOST="${RELAY_HOST:-$RECEIVER_HOST}"
BIN="${RUST_BIN:-./experiments/native-dataplane/rust/target/release/aegis-rust-bench}"
PORT="${PORT:-18711}"; DISCOVERY_MS="${DISCOVERY_MS:-25}"
GE_P="${GE_P:-2}"; GE_R="${GE_R:-20}"; JIT_F="${JIT_F:-8}"; JIT_R="${JIT_R:-2}"
OUT="${OUT:-wan-two-host.jsonl}"
CELL="${RATE}/${RTT}/ge${GE_P}-${GE_R}"
BYTES=$(awk "BEGIN{b=$RATE*1000000/8*2; if(b<2097152)b=2097152; if(b>67108864)b=67108864; printf \"%d\", b}")
HALF=$(awk "BEGIN{print $RTT/2}")
echo "# two-host WAN rate=${RATE}Mb/s rtt=${RTT}ms reps=${REPS} cell=${CELL} apply=${APPLY}"
echo "# sender=${SENDER_HOST:-<unset>} relay=${RELAY_HOST:-<unset>} receiver=${RECEIVER_HOST:-<unset>}"
echo "# GE gemodel p=${GE_P}% r=${GE_R}% loss-bad=90% loss-good=0.1%; jitter fwd=${JIT_F}ms rev=${JIT_R}ms"
if [ "$APPLY" = 1 ]; then
  [ "${AEGIS_WAN_CONFIRM:-}" = "two-host-authorized" ] || {
    echo "refusing --apply: set AEGIS_WAN_CONFIRM=two-host-authorized only with Lucas authorizing hosts/cost" >&2; exit 1; }
  [ -n "$SENDER_HOST" ] && [ -n "$RECEIVER_HOST" ] || {
    echo "refusing --apply: SENDER_HOST and RECEIVER_HOST required" >&2; exit 1; }
fi
run() { echo "+ $*"; if [ "$APPLY" = 1 ]; then "$@"; fi; }
# Build + selftest on every host (arm B contract probe before any traffic).
for h in "$SENDER_HOST" "$RELAY_HOST" "$RECEIVER_HOST"; do
  [ -n "$h" ] || continue
  run ssh "$h" "cd aegis && (cd experiments/native-dataplane/rust && cargo build --release) && $BIN --selftest"
done
if [ -n "${NETEM_IF:-}" ]; then
  run ssh "$SENDER_HOST" "sudo tc qdisc add dev $NETEM_IF root netem delay ${HALF}ms ${JIT_F}ms loss gemodel ${GE_P}% ${GE_R}% 90% 0.1%"
  run ssh "$RECEIVER_HOST" "sudo tc qdisc add dev $NETEM_IF root netem delay ${HALF}ms ${JIT_R}ms loss gemodel ${GE_P}% ${GE_R}% 90% 0.1%"
  echo "# teardown after campaign: sudo tc qdisc del dev $NETEM_IF root  (both hosts)"
else
  echo "# NETEM_IF unset: no synthetic impairment; cells are real-path only"
fi
# Long-lived roles (operator starts them in tmux/systemd; printed here so
# the topology is explicit -- sink on receiver, relays peel one AEAD layer).
echo "# start on receiver: $BIN --role=sink --bind=0.0.0.0:$PORT"
echo "# start on relay (C/D 1-hop): $BIN --role=relay --bind=0.0.0.0:$((PORT+1)) --next=<receiver-ip>:$PORT --layer=0 --last=1"
echo "# start on relay (B 3-hop): layers 2,1,0 chained on ports $((PORT+2)),$((PORT+3)),$((PORT+4)), last=1 on layer 0"
rep=0
while [ "$rep" -lt "$REPS" ]; do
  for spec in "direct 0 none 0 $PORT" "B 3 miss 0 $((PORT+2))" \
              "C 1 miss $DISCOVERY_MS $((PORT+1))" \
              "D-miss 1 miss $DISCOVERY_MS $((PORT+1))" \
              "D-hit 1 hit $DISCOVERY_MS 0"; do
    set -- $spec; arm="$1"; hops="$2"; cache="$3"; disc="$4"; peer_port="$5"
    peer=""
    [ "$peer_port" != 0 ] && peer="--peer=<relay-or-receiver-ip>:$peer_port"
    echo "# rep=${rep} arm=${arm} hops=${hops} cache=${cache}"
    run ssh "$SENDER_HOST" "$BIN --interface=wan-v1 --arm=$arm --cell-id=$CELL --rep=$rep --rate-mbps=$RATE --rtt-ms=$RTT --bytes=$BYTES --frame=65536 --hops=$hops --discovery-ms=$disc --cache=$cache --impair=off $peer >> $OUT"
  done
  rep=$((rep + 1))
done
echo "# gates: python3 experiments/native-dataplane/wan_arm_contract.py $OUT"
if [ "$APPLY" = 0 ]; then echo "# dry-run only; no host contacted, no traffic sent"; fi
