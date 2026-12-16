# Deployable non-loopback profile + paired Surface benchmark (#167)

Milestone slice: a relay path that can run outside loopback under an
explicit, fail-closed operator profile, a paired direct-vs-AEGIS
benchmark harness, and a data-plane batching profile measured
before/after in the same interleaved campaign. **No public deployment
was performed, no WAN number is claimed, and no 95% velocity/anonymity
or ZK claim is made.** Public deployment and any real WAN campaign
remain operator (Lucas) decisions.

## What changed

- **Opt-in deploy profile** (`allow_non_loopback=True` on client,
  descriptor and relay; default remains loopback-only everywhere).
  Literal IPv4 only (no DNS, so no rebinding); unspecified, multicast,
  link-local and reserved endpoints are rejected.
- **Fail-closed relay bind**: a non-loopback bind refuses to start
  without an identity signing key, an `authorized_peer_ids` policy
  (empty = clients only) and an `allowed_next_hops` policy (empty =
  exit-only). Destinations stay allowlist-only, so the relay is not an
  open proxy and EXTEND cannot be used as an SSRF/port-scan primitive.
- **Authenticated entry**: non-loopback relays require LINK_HELLO
  before CREATE and mode-2 (timestamped) peer hellos; local peer
  policy is now enforced with or without a directory verifier
  (previously only on the directory path).
- **`aegis-relay-node --config relay.json`**: one process per relay,
  private keys in separate 0600 raw-32-byte files generated on first
  start, public descriptor printed as one JSON line. See
  `examples/relay-node.example.json` (TEST-NET-3 addresses are
  placeholders).
- **`aegis-wan-bench`**: paired harness — same controlled echo
  endpoint and payload for direct and AEGIS arms, randomized
  interleaved order, warmup recorded, failures kept, goodput /
  setup / probe-RTT p50/p95, integrity, tier label, no IP addresses
  in the report. Local testbed mode (loopback or `0.0.0.0` bind with
  advertised host) and external mode (`--descriptors` +
  `--destination`) for operator-deployed relays.
- **Batched data-plane profile** (defaults unchanged): 64 KiB stream
  events (was 16 KiB), 256 KiB initial / 1 MiB max read window (was
  64/256 KiB), 256 KiB credit batch and write chunk. Protocol window
  cap raised to 4 MiB; operating defaults are the historical values.
  Mixed-version note: chunk/window sizes are config, not negotiated —
  all relays and the client in a circuit must use the same profile.
- **Pacing**: TCP_NODELAY on relay/client/destination sockets;
  `--tcp-congestion bbr` is attempted via `TCP_CONGESTION` and the
  report records whether the kernel applied it (the measurement host
  kernel offers only reno/cubic, so BBR was **not** applied and no
  BBR benefit is claimed).

## Measured before/after (same campaign, interleaved)

Host: Linux x86-64, Python 3.12.3, all relays+client+echo in one
process; 1 MiB payload, 5 trials/arm, seed 20261216, integrity
verified in every trial.

| Tier | Direct median | AEGIS baseline | AEGIS batched | Batched vs baseline | Batched % of direct |
|---|---:|---:|---:|---:|---:|
| loopback | 6,703 Mb/s | 248 Mb/s | 450 Mb/s | **+81%** | 6.7% |
| non-loopback bind (`0.0.0.0`, advertised loopback, full profile) | 4,411 Mb/s | 241 Mb/s | 375 Mb/s | **+56%** | 8.5% |

Probe RTT p95: direct 0.18–0.20 ms, AEGIS 0.64–1.07 ms. Circuit setup
median: AEGIS 14–18 ms vs direct connect 0.5 ms. Absolute numbers move
with host load; the paired interleaved delta is the result.

Reproduce:

```bash
PYTHONPATH=src aegis-wan-bench --compare-profiles \
  --trials 5 --payload-bytes 1048576
PYTHONPATH=src aegis-wan-bench --bind-host 0.0.0.0 \
  --advertised-host 127.0.0.1 --compare-profiles \
  --trials 5 --payload-bytes 1048576
```

## Stage decomposition / roofline (why the headline moved, and its ceiling)

Per 1 MiB echo transfer, deterministic stage counts
(`stage_decomposition` in every report):

| Stage | Baseline | Batched |
|---|---:|---:|
| Response events (16 KiB → 64 KiB) | 64 | 16 |
| Write commands (64 KiB → 256 KiB) | 16 | 4 |
| Window-update commands (approx.) | 15 | 3 |
| AEAD seal/open operations (approx., 3 hops) | 570 | 138 |

cProfile top costs are AEAD decrypt/encrypt and per-frame socket
send/recv + `drain()` at each hop — i.e. per-frame, not per-byte,
overhead dominates, plus credit stalls when the 64 KiB initial window
empties. Batching attacks exactly those two stages, hence +56–81%.

Roofline: direct loopback runs at 4.4–6.7 Gb/s because there is no
network. 95% (or even 60%) of that through a 3-hop Python AEAD data
plane in one process would require 2.6–6.4 Gb/s of per-frame
processing — roughly an order of magnitude above the measured
450 Mb/s ceiling. **The hypothesis "reach ≥60–95% of direct on
loopback" is eliminated by measurement, not by opinion.** The
percentage-of-direct metric only becomes meaningful when the direct
arm is capped by a real link: on a 100 Mb/s WAN path the CPU ceiling
(≥375 Mb/s measured) is no longer the binding constraint — the read
window is. Window-capped throughput at 50 ms RTT: baseline
256 KiB window ⇒ ≈42 Mb/s; batched 1 MiB window ⇒ ≈168 Mb/s. That is
the WAN-relevant effect of this slice, and it is exactly what the
external mode of the harness is built to verify.

## Recommendation on the 95% velocity goal

Below the 30% cut on every same-host tier (6.7–8.5% of direct), so:
**abandon "95% of Surface velocity" as a loopback/same-host goal** and
replace it with staged, falsifiable gates — (1) batched profile
merged with paired delta ≥ +30% (this slice: +56–81%); (2) external
paired campaign on operator hosts with netem/WAN tiers separated,
gate ≥50% of direct goodput on a ≤100 Mb/s link at metro RTT;
(3) only then revisit a ≥90% external gate per #167's pre-registered
definition. PIR arms (2-server/SimplePIR/sharding) are a separate
headline and were not mixed into this velocity slice.

## Netem recipe (operator host / netns, not run here)

The measurement VM has no CAP_NET_ADMIN and its interface IP is
host-intercepted, so netem was not applied to the shared loopback.
On an operator-controlled host or network namespace:

```bash
# metro: 20 ms RTT, 100 Mb/s, 0.1% loss (apply on the relay-facing iface)
sudo tc qdisc add dev eth0 root netem delay 10ms loss 0.1% rate 100mbit
PYTHONPATH=src aegis-wan-bench \
  --descriptors relays.json --destination <echo-host>:<port> \
  --allow-non-loopback --profile batched --trials 10 \
  --label netem=metro-20ms-100mbps --label region=<region>
sudo tc qdisc del dev eth0 root
```

Keep loopback, emulated (netem) and real-WAN tiers in separate
reports, per #167. Synthetic payloads only; no browsing history.

## Limits

- Directory-authorized routes remain loopback-only; the deploy profile
  uses pinned descriptors + local peer policy, not directory discovery.
- One process/host measurements share CPU between client and relays;
  external mode is required for WAN-tier numbers.
- Relay identity/onion keys are operator-managed files; rotation,
  revocation and multi-operator trust are still open decisions.
- This slice does not prove anonymity, correlation resistance, or
  production readiness.

## Bulk profile + sliding-window writes (follow-up slice)

Next measurable data-plane step after `batched`, still opt-in and with
defaults/`batched` unchanged:

- **`bulk` profile**: 256 KiB stream chunk (protocol cap), 1 MiB initial /
  4 MiB max stream window (window cap), 1 MiB credit batch, 256 KiB write
  chunk, pipeline depth 4 (the relay in-flight cap). Trade-offs: up to
  ~4 MiB of window per stream, 256 KiB head-of-line granularity, and a
  distinguishable traffic profile — bulk paths only, and every circuit
  endpoint must run the same profile (sizes are config, not negotiated).
- **Sliding-window `write_pipelined`** (direct scheduler): refill one WRITE
  as each ACK returns instead of barrier-waiting for a whole batch; sends
  stay sequential from one coroutine, so destination-write order is payload
  order, and unacked commands never exceed the relay cap. The fair
  scheduler keeps its measured batch submission. Transport `drain()` is
  now backpressure-only (write buffer > 1 MiB).
- **Paired CPU metric**: every trial now records `process_cpu_ms`
  (client+relays+echo share the benchmark process), which separates
  data-plane cost from host contention that moves wall-clock goodput.
  A write failure also fails its trial immediately instead of after the
  60 s read timeout.

Deterministic stage counts per 4 MiB echo (`stage_decomposition`):
response events 64 (`batched`) → 16 (`bulk`), AEAD operations ≈570 → ≈210,
write-ACK barrier rounds 8 → 1.

Measured 2026-12-16, loopback, 9 trials/arm interleaved, integrity 100%,
on a heavily contended shared host (load average 6–11 on 1.5 shared CPUs;
absolute wall numbers are depressed and move between campaigns, so the
paired CPU delta is the load-resistant result). Three campaigns, medians:

| Payload | Direct | `batched` | `bulk` | Bulk % of direct | CPU ms `batched` → `bulk` |
|---|---:|---:|---:|---:|---:|
| 1 MiB | 3,141–5,595 Mb/s | 96–103 Mb/s | 103–116 Mb/s | 2.1–3.3% | 21.5–24.4 → 18.5–19.8 (−14–19%) |
| 4 MiB | 2,745–4,565 Mb/s | 116–152 Mb/s | 110–173 Mb/s | 3.8–4.8% | 80.0–90.5 → 70.8–81.4 |

`bulk` beat `batched` on wall goodput in 5 of 6 campaign cells and on CPU
in all 6. Earlier same-day campaigns on a quieter host measured `batched`
at 450 Mb/s (6.7% of direct, above); no new absolute ceiling is claimed
from the contended runs. Reproduce:

```bash
PYTHONPATH=src aegis-wan-bench --compare-bulk \
  --trials 9 --payload-bytes 4194304
```

WAN relevance is the window, not loopback wall time: window-capped
throughput at 50 ms RTT rises from ≈42 Mb/s (baseline 256 KiB) and
≈168 Mb/s (`batched` 1 MiB) to ≈671 Mb/s (`bulk` 4 MiB), so on a
≤100 Mb/s metro link the window stops binding below ~335 ms RTT and the
external paired campaign (gate ≥50% of direct, see recommendation above)
becomes a CPU/link test instead of a credit test.

Next bottleneck, by CPU attribution: per-byte AEAD plus asyncio buffer
copies in one Python process (~71–90 ms process CPU per 4 MiB across
client+3 relays+echo). The next falsifiable steps are (1) the external
metro campaign with one `aegis-relay-node` process per relay (removes the
shared-process CPU ceiling from the measurement), then (2) a native or
zero-copy data plane if the external gate still fails on CPU. No 95%
velocity, anonymity or ZK claim is made.
