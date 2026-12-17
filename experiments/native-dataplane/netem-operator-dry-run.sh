#!/usr/bin/env bash
# AEGIS netem paired-experiment operator helper — DESIGN ARTIFACT, dry-run by default.
# Applying requires AEGIS_NETEM_APPLY=1 and must only run on experiment hosts.
# Delay below is ONE-WAY (RTT/2): apply the same profile on BOTH hosts' egress.
set -euo pipefail

# profile: rate_mbit oneway_delay_ms jitter_ms loss_pct reorder_pct reorder_gap_pct
profile_params() {
  case "$1" in
    P0) echo "0 0 0 0 0 0" ;;
    P1) echo "200 10 1 0.1 0.1 25" ;;
    P2) echo "50 30 3 0.5 0.5 25" ;;
    P3) echo "50 75 5 1 1 25" ;;
    P4) echo "10 40 15 3 2 25" ;;
    P5) echo "50 30 10 0.1 5 25" ;;
    P6) echo "100 30 3 0.5 0.5 25" ;; # asymmetric: run P6-down (10mbit) on the other host
    P6-down) echo "10 30 3 0.5 0.5 25" ;;
    P7) echo "50 30 3 0.5 0.5 25" ;;  # plus MTU change, see design doc §3
    *) echo "unknown profile: $1 (P0..P7, P6-down)" >&2; exit 2 ;;
  esac
}

cmds_for() { # profile iface -> prints tc commands (does not run them)
  local profile=$1 iface=$2 rate delay jitter loss reorder gap
  read -r rate delay jitter loss reorder gap <<<"$(profile_params "$profile")"
  echo "tc qdisc del dev $iface root 2>/dev/null || true"
  if [ "$profile" = "P0" ]; then echo "# P0: no impairment (calibration only)"; return; fi
  echo "tc qdisc add dev $iface root handle 1: netem delay ${delay}ms ${jitter}ms distribution normal loss ${loss}% reorder ${reorder}% ${gap}%"
  # tbf as child for rate shaping; burst/limit sized for the profile rate, calibrate via R0
  echo "tc qdisc add dev $iface parent 1:1 handle 10: tbf rate ${rate}mbit burst 64kb limit 512kb"
  echo "tc -s qdisc show dev $iface"
}

run_or_print() { # reads commands on stdin
  if [ "${AEGIS_NETEM_APPLY:-0}" = "1" ]; then
    echo "APPLYING (AEGIS_NETEM_APPLY=1):" >&2; bash -x
  else
    echo "# DRY-RUN (set AEGIS_NETEM_APPLY=1 on the experiment host to apply):"; cat
  fi
}

case "${1:-}" in
  check)
    echo "== read-only environment check =="
    uname -a; command -v tc iperf3 ping || true
    tc qdisc show || true; ip -br link || true
    chronyc tracking 2>/dev/null || timedatectl 2>/dev/null || true
    nproc; free -h | head -2 ;;
  show)  cmds_for "${2:?profile}" "${3:?iface}" ;;
  apply) cmds_for "${2:?profile}" "${3:?iface}" | run_or_print ;;
  clear) echo "tc qdisc del dev ${2:?iface} root 2>/dev/null || true
tc qdisc show dev ${2}" | run_or_print ;;
  *) echo "usage: $0 check | show <profile> <iface> | apply <profile> <iface> | clear <iface>" >&2; exit 2 ;;
esac
