#!/bin/sh
# Real netem, paired direct-vs-AEGIS, on ONE Linux host (GitHub Actions
# ubuntu-latest, no extra hosts/cost): two netns + veth pair, tc
# tbf+netem on EACH egress (RTT/2 one-way each way), wan_harness split
# --role=tx/--role=rx --impair=off --transport=udp across the veth.
# This is netem EMULATION on one runner: not WAN, no 95%/ZK claim.
# Supersedes the lo limitation of netem_operator.sh (shared tbf both
# directions, one netns) for this paired question; that script stays.
# Usage (root/CAP_NET_ADMIN): ./netem_veth_pair.sh PROFILE [OUT_JSON]
# Profiles pre-registered in docs/NETEM-VETH-GHA-GATE.md. Arms per block
# (ABBA order): direct=hops0/baseline, aegis=hops1/recovery; identical
# bytes/frame/rate/rtt/seed per block. Frame 1200B < MTU 1500 (no frag).
set -eu
PROFILE="${1:-burst-jitter-reorder}"; OUT="${2:-netem-veth-evidence.json}"
# Campaign defaults are the pre-registered full evidence (5 ABBA blocks,
# 4 MiB). Namespaced NETEM_* overrides only: generic REPS/BYTES from a
# caller (e.g. the old CI smoke env) must not silently shrink evidence.
REPS="${NETEM_REPS:-5}"; BYTES="${NETEM_BYTES:-4194304}"; SEED="${SEED:-20261217}"
# AEGIS arm hops: 1 = legacy 1-hop bulk (default, old evidence unchanged);
# 3 = Fast-profile dataplane approximation (docs/NETEM-THREE-PROFILES-20261218.md).
# Shielded/Streaming shaping is NOT in wan_harness: do not label hops=3 as them.
AEGIS_HOPS="${AEGIS_HOPS:-1}"
case "$AEGIS_HOPS" in 1|3) ;; *) echo "AEGIS_HOPS must be 1 or 3" >&2; exit 2 ;; esac
BIN="${WAN_HARNESS:-./wan_harness}"; HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Per-direction: FWD = tx->rx data path, REV = rx->tx ACK path.
# Symmetric profiles set FWD=REV (delay RTT/2 each, as pre-registered).
# Asymmetric profiles (docs/NETEM-VETH-GHA-GATE.md, 2026-12-17):
#   asym-ack-throttled: 25:1 rate, REV delay/jitter/loss >> FWD; ACK
#     clock (136B ACK/frame) caps goodput well below FWD rate.
#   asym-rev-loss-jitter: REV loss/jitter/delay heavy, rate 5:1.
# Harness --rate-mbps=FWD rate (pacing/window), --rtt-ms=FWD+REV delay.
# RATE_FWD RATE_REV DELAY_FWD DELAY_REV JIT_FWD JIT_REV LOSS_FWD LOSS_REV REORDER_FWD REORDER_REV
case "$PROFILE" in
  burst-jitter-reorder) RATE_FWD=50; RATE_REV=50; DELAY_FWD=30; DELAY_REV=30; JIT_FWD=5;  JIT_REV=5;  LOSS_FWD="gemodel 2% 20% 90% 0.1%"; LOSS_REV="$LOSS_FWD"; REORDER_FWD=1; REORDER_REV=1 ;;
  reorder-heavy)        RATE_FWD=50; RATE_REV=50; DELAY_FWD=30; DELAY_REV=30; JIT_FWD=10; JIT_REV=10; LOSS_FWD="0.5%";                     LOSS_REV="$LOSS_FWD"; REORDER_FWD=5; REORDER_REV=5 ;;
  lossy-mobile)         RATE_FWD=10; RATE_REV=10; DELAY_FWD=40; DELAY_REV=40; JIT_FWD=15; JIT_REV=15; LOSS_FWD="gemodel 3% 15% 85% 0.5%"; LOSS_REV="$LOSS_FWD"; REORDER_FWD=2; REORDER_REV=2 ;;
  asym-ack-throttled)   RATE_FWD=50; RATE_REV=2;  DELAY_FWD=20; DELAY_REV=60; JIT_FWD=2;  JIT_REV=10; LOSS_FWD="0.5%";                     LOSS_REV="2%";        REORDER_FWD=1; REORDER_REV=2 ;;
  asym-rev-loss-jitter) RATE_FWD=25; RATE_REV=5;  DELAY_FWD=15; DELAY_REV=45; JIT_FWD=2;  JIT_REV=15; LOSS_FWD="0.2%";                     LOSS_REV="gemodel 3% 15% 85% 0.5%"; REORDER_FWD=0; REORDER_REV=2 ;;
  *) echo "unknown profile $PROFILE" >&2; exit 2 ;;
esac
RATE=$RATE_FWD; RTT=$((DELAY_FWD + DELAY_REV)); JIT=$JIT_FWD; LOSS=$LOSS_FWD; REORDER=$REORDER_FWD
if [ "${NETEM_VETH_DRY_RUN:-0}" = 1 ]; then
  printf '{"profile":"%s","aegis_hops":%s,"rate_fwd_mbit":%s,"rate_rev_mbit":%s,"delay_fwd_ms":%s,"delay_rev_ms":%s,"rtt_ms":%s,"jit_fwd_ms":%s,"jit_rev_ms":%s,"loss_fwd":"%s","loss_rev":"%s","reorder_fwd_pct":%s,"reorder_rev_pct":%s}\n' \
    "$PROFILE" "$AEGIS_HOPS" "$RATE_FWD" "$RATE_REV" "$DELAY_FWD" "$DELAY_REV" "$RTT" "$JIT_FWD" "$JIT_REV" "$LOSS_FWD" "$LOSS_REV" "$REORDER_FWD" "$REORDER_REV"
  exit 0
fi
[ "$(id -u)" = 0 ] || { echo "need root/CAP_NET_ADMIN" >&2; exit 1; }
[ -x "$BIN" ] || { echo "build: cc -O2 -o wan_harness wan_harness.c -lcrypto -lpthread -lm" >&2; exit 1; }
modprobe sch_netem 2>/dev/null || true
TXNS="aegis-tx-$$"; RXNS="aegis-rx-$$"; WORK=$(mktemp -d)
cleanup() { ip netns del "$TXNS" 2>/dev/null || true; ip netns del "$RXNS" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ip netns add "$TXNS"; ip netns add "$RXNS"
ip link add veth-tx type veth peer name veth-rx
ip link set veth-tx netns "$TXNS"; ip link set veth-rx netns "$RXNS"
ip -n "$TXNS" addr add 10.99.0.1/30 dev veth-tx; ip -n "$RXNS" addr add 10.99.0.2/30 dev veth-rx
ip -n "$TXNS" link set lo up; ip -n "$RXNS" link set lo up
ip -n "$TXNS" link set veth-tx up; ip -n "$RXNS" link set veth-rx up
# tx egress = FWD (data), rx egress = REV (ACK): apply per-direction.
apply_dir() { # ns dev rate delay jit loss reorder
  ip netns exec "$1" tc qdisc add dev "$2" root handle 1: tbf rate "${3}mbit" burst 64kb latency 400ms
  # shellcheck disable=SC2086
  ip netns exec "$1" tc qdisc add dev "$2" parent 1:1 handle 10: netem \
    delay "${4}ms" "${5}ms" distribution normal loss $6 reorder "${7}%" 25%
}
apply_dir "$TXNS" veth-tx "$RATE_FWD" "$DELAY_FWD" "$JIT_FWD" "$LOSS_FWD" "$REORDER_FWD"
apply_dir "$RXNS" veth-rx "$RATE_REV" "$DELAY_REV" "$JIT_REV" "$LOSS_REV" "$REORDER_REV"
ip netns exec "$TXNS" tc qdisc show dev veth-tx > "$WORK/qdisc-tx.txt"
ip netns exec "$RXNS" tc qdisc show dev veth-rx > "$WORK/qdisc-rx.txt"
cat "$WORK/qdisc-tx.txt" "$WORK/qdisc-rx.txt"
# Calibration ping: discard a warm-up burst first (neighbor/ARP
# resolution + qdisc/tbf settle are one-off transients that skew a
# 20-sample mean, worst on lossy-mobile), then 50 samples; the gate
# checks the MEDIAN against the same pre-registered tolerance.
ip netns exec "$TXNS" ping -c 5 -i 0.2 -W 2 10.99.0.2 > /dev/null 2>&1 || true
ip netns exec "$TXNS" ping -c 50 -i 0.1 -W 2 10.99.0.2 > "$WORK/ping.txt" || true
cat "$WORK/ping.txt"
run_arm() { # block arm hops mode port
  ip netns exec "$RXNS" "$BIN" --role=rx --impair=off --transport=udp \
    --bind-ip=10.99.0.2 --port="$5" --rate-mbps="$RATE" --rtt-ms="$RTT" \
    --bytes="$BYTES" --frame=1200 --hops="$3" --mode="$4" --seed="$SEED" \
    > "$WORK/run-$1-$2-rx.json" 2> "$WORK/run-$1-$2-rx.err" &
  rxpid=$!
  # readiness: rx must be bound/listening before tx sends (no fixed sleep)
  ready=0; for _ in $(seq 1 50); do
    kill -0 "$rxpid" 2>/dev/null || break
    if ip netns exec "$RXNS" ss -lun 2>/dev/null | grep -q "10.99.0.2:$5"; then ready=1; break; fi
    sleep 0.1
  done
  echo "block $1 $2 rx_ready=$ready port=$5"
  # tx binds its veth address explicitly: source must be 10.99.0.1 so ACKs
  # return across the veth (loopback source to peer netns fails sendto)
  timeout 90 ip netns exec "$TXNS" "$BIN" --role=tx --impair=off --transport=udp \
    --bind-ip=10.99.0.1 --peer-ip=10.99.0.2 --peer-port="$5" --rate-mbps="$RATE" --rtt-ms="$RTT" \
    --bytes="$BYTES" --frame=1200 --hops="$3" --mode="$4" --seed="$SEED" \
    > "$WORK/run-$1-$2-tx.json" 2> "$WORK/run-$1-$2-tx.err" || true
  # tx done => rx exits on tx FIN teardown; if every FIN copy was lost
  # rx falls back to its 30s post-complete grace (final-ACK loss burst),
  # so wait past that before killing -- killing earlier would destroy
  # the rx JSON and fabricate complete=0. Cap still fails a dead arm
  # with evidence instead of hanging to the rx 120s bound.
  for _ in $(seq 1 40); do kill -0 "$rxpid" 2>/dev/null || break; sleep 1; done; kill "$rxpid" 2>/dev/null || true; wait "$rxpid" || true
  echo "block $1 $2 tx=$(cat "$WORK/run-$1-$2-tx.json" 2>/dev/null) rx=$(cat "$WORK/run-$1-$2-rx.json" 2>/dev/null)"
  echo "block $1 $2 tx_err=$(cat "$WORK/run-$1-$2-tx.err" 2>/dev/null) rx_err=$(cat "$WORK/run-$1-$2-rx.err" 2>/dev/null)"
}
port=41000; block=0
while [ "$block" -lt "$REPS" ]; do
  if [ $((block % 2)) -eq 0 ]; then order="direct aegis"; else order="aegis direct"; fi
  for arm in $order; do port=$((port + 1))
    if [ "$arm" = direct ]; then run_arm "$block" direct 0 baseline "$port";
    else run_arm "$block" aegis "$AEGIS_HOPS" recovery "$port"; fi
  done
  block=$((block + 1))
done
ip netns exec "$TXNS" tc -s qdisc show dev veth-tx > "$WORK/qdisc-tx-stats.txt" || true
ip netns exec "$RXNS" tc -s qdisc show dev veth-rx > "$WORK/qdisc-rx-stats.txt" || true
PROFILE="$PROFILE" RATE="$RATE" RTT="$RTT" JIT="$JIT" LOSS="$LOSS" REORDER="$REORDER" \
RATE_FWD="$RATE_FWD" RATE_REV="$RATE_REV" DELAY_FWD="$DELAY_FWD" DELAY_REV="$DELAY_REV" \
JIT_FWD="$JIT_FWD" JIT_REV="$JIT_REV" LOSS_FWD="$LOSS_FWD" LOSS_REV="$LOSS_REV" \
REORDER_FWD="$REORDER_FWD" REORDER_REV="$REORDER_REV" \
BYTES="$BYTES" SEED="$SEED" AEGIS_HOPS="$AEGIS_HOPS" WORK="$WORK" python3 - <<'PY'
import glob, json, os, re
w = os.environ["WORK"]
import statistics
ping = open(f"{w}/ping.txt").read()
m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", ping)
samples = [float(x) for x in re.findall(r"time[=<]([\d.]+) ms", ping)]
runs = []
for txf in sorted(glob.glob(f"{w}/run-*-tx.json")):
    mm = re.search(r"run-(\d+)-(\w+)-tx\.json$", txf)
    try: tx = json.load(open(txf))
    except Exception: tx = {"complete": 0, "goodput_mbps": 0, "lat_p99_ms": 0, "retx": 0, "wall_s": 0}
    try: rx = json.load(open(txf.replace("-tx.json", "-rx.json")))
    except Exception: rx = {"complete": 0, "verify_fail": -1}
    runs.append({"block": int(mm.group(1)), "arm": mm.group(2), "tx": tx, "rx": rx})
ev = {
  "experiment": "netem-veth-paired-direct-vs-aegis",
  "host": "single runner, 2 netns + veth, tc tbf+netem both egress",
  "profile": {"name": os.environ["PROFILE"], "rate_mbit": int(os.environ["RATE"]),
              "rtt_ms": int(os.environ["RTT"]), "jitter_ms": int(os.environ["JIT"]),
              "loss": os.environ["LOSS"], "reorder_pct": int(os.environ["REORDER"]),
              "bytes": int(os.environ["BYTES"]), "frame": 1200, "seed": int(os.environ["SEED"]),
              "aegis_hops": int(os.environ["AEGIS_HOPS"]),
              "asymmetric": os.environ["RATE_FWD"] != os.environ["RATE_REV"] or os.environ["DELAY_FWD"] != os.environ["DELAY_REV"],
              "directions": {
                "fwd_data_tx_to_rx": {"rate_mbit": int(os.environ["RATE_FWD"]), "delay_ms": int(os.environ["DELAY_FWD"]),
                  "jitter_ms": int(os.environ["JIT_FWD"]), "loss": os.environ["LOSS_FWD"], "reorder_pct": int(os.environ["REORDER_FWD"])},
                "rev_ack_rx_to_tx": {"rate_mbit": int(os.environ["RATE_REV"]), "delay_ms": int(os.environ["DELAY_REV"]),
                  "jitter_ms": int(os.environ["JIT_REV"]), "loss": os.environ["LOSS_REV"], "reorder_pct": int(os.environ["REORDER_REV"])}}},
  "calibration": {"ping_rtt_ms_avg": float(m.group(1)) if m else -1,
                  "ping_rtt_ms_median": statistics.median(samples) if samples else -1,
                  "ping_samples_received": len(samples),
                  "ping_samples_sent": 50, "ping_warmup_discarded": 5,
                  "qdisc_netem_present": all("netem" in open(f"{w}/qdisc-{s}.txt").read() for s in ("tx", "rx")),
                  "qdisc_tx": open(f"{w}/qdisc-tx.txt").read(), "qdisc_rx": open(f"{w}/qdisc-rx.txt").read(),
                  "qdisc_tx_stats": open(f"{w}/qdisc-tx-stats.txt").read(),
                  "qdisc_rx_stats": open(f"{w}/qdisc-rx-stats.txt").read()},
  "runs": runs,
}
json.dump(ev, open(f"{w}/raw.json", "w"), indent=2)
PY
python3 "$HERE/netem_veth_gate.py" "$WORK/raw.json" "$OUT"
echo "evidence: $OUT"
