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
REPS="${REPS:-5}"; BYTES="${BYTES:-4194304}"; SEED="${SEED:-20261217}"
BIN="${WAN_HARNESS:-./wan_harness}"; HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# rate_mbit rtt_ms jitter_ms loss_spec reorder_pct
case "$PROFILE" in
  burst-jitter-reorder) RATE=50; RTT=60; JIT=5;  LOSS="gemodel 2% 20% 90% 0.1%"; REORDER=1 ;;
  reorder-heavy)        RATE=50; RTT=60; JIT=10; LOSS="0.5%";                     REORDER=5 ;;
  lossy-mobile)         RATE=10; RTT=80; JIT=15; LOSS="gemodel 3% 15% 85% 0.5%"; REORDER=2 ;;
  *) echo "unknown profile $PROFILE" >&2; exit 2 ;;
esac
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
HALF=$(awk "BEGIN{print $RTT/2}")
for spec in "$TXNS veth-tx" "$RXNS veth-rx"; do set -- $spec
  ip netns exec "$1" tc qdisc add dev "$2" root handle 1: tbf rate "${RATE}mbit" burst 64kb latency 400ms
  # shellcheck disable=SC2086
  ip netns exec "$1" tc qdisc add dev "$2" parent 1:1 handle 10: netem \
    delay "${HALF}ms" "${JIT}ms" distribution normal loss $LOSS reorder "${REORDER}%" 25%
done
ip netns exec "$TXNS" tc qdisc show dev veth-tx > "$WORK/qdisc-tx.txt"
ip netns exec "$RXNS" tc qdisc show dev veth-rx > "$WORK/qdisc-rx.txt"
cat "$WORK/qdisc-tx.txt" "$WORK/qdisc-rx.txt"
ip netns exec "$TXNS" ping -c 20 -i 0.2 -W 2 10.99.0.2 > "$WORK/ping.txt" || true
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
  # tx done => rx finishes within its 2s grace if it received everything;
  # cap the wait so a dead arm fails fast with evidence, not after 120s
  for _ in $(seq 1 15); do kill -0 "$rxpid" 2>/dev/null || break; sleep 1; done; kill "$rxpid" 2>/dev/null || true; wait "$rxpid" || true
  echo "block $1 $2 tx=$(cat "$WORK/run-$1-$2-tx.json" 2>/dev/null) rx=$(cat "$WORK/run-$1-$2-rx.json" 2>/dev/null)"
  echo "block $1 $2 tx_err=$(cat "$WORK/run-$1-$2-tx.err" 2>/dev/null) rx_err=$(cat "$WORK/run-$1-$2-rx.err" 2>/dev/null)"
}
port=41000; block=0
while [ "$block" -lt "$REPS" ]; do
  if [ $((block % 2)) -eq 0 ]; then order="direct aegis"; else order="aegis direct"; fi
  for arm in $order; do port=$((port + 1))
    if [ "$arm" = direct ]; then run_arm "$block" direct 0 baseline "$port";
    else run_arm "$block" aegis 1 recovery "$port"; fi
  done
  block=$((block + 1))
done
ip netns exec "$TXNS" tc -s qdisc show dev veth-tx > "$WORK/qdisc-tx-stats.txt" || true
ip netns exec "$RXNS" tc -s qdisc show dev veth-rx > "$WORK/qdisc-rx-stats.txt" || true
PROFILE="$PROFILE" RATE="$RATE" RTT="$RTT" JIT="$JIT" LOSS="$LOSS" REORDER="$REORDER" \
BYTES="$BYTES" SEED="$SEED" WORK="$WORK" python3 - <<'PY'
import glob, json, os, re
w = os.environ["WORK"]
ping = open(f"{w}/ping.txt").read()
m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", ping)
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
              "bytes": int(os.environ["BYTES"]), "frame": 1200, "seed": int(os.environ["SEED"])},
  "calibration": {"ping_rtt_ms_avg": float(m.group(1)) if m else -1,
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
