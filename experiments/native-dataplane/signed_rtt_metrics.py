#!/usr/bin/env python3
"""Measurer-signed RTT metrics vs relay self-report (paired model).

Gap (docs/ROADMAP.md item 1 follow-up): geometric-floor validation
bounds lying but a tolerance-aware attacker advertising plausible RTT
(at floor) still captures a median 40% of selections vs 4% baseline
(experiments/RTT-ADAPTIVE-FORGERY-REPORT-v0.27.md). The recorded
remedy is measured/signed directory metrics; none existed (dedupe
2026-12-17: no signed-metric code, open PRs ablation/correlation/
docs only).

Slice: independent measurers probe each relay link and sign
(measurer, relay, rtt_ms, epoch); the verifier accepts a relay RTT
only as the median of >=2 distinct measurers in a fresh epoch, with
a persistent high-water mark per (measurer, relay): replayed older
epochs and same-epoch conflicting values are rejected fail-closed.
Relay self-signed, tampered, stale and unknown-measurer reports are
rejected. Authenticity here is HMAC-SHA256 with measurer keys held
by the verifier -- a model of measurer authenticity (the relay does
not hold the key, so it cannot forge); production must use Ed25519
as in src/anonlab/directory.py, because an HMAC verifier can forge.
Collusion sensitivity: 1 of 3 measurers lying low (median quorum
should bound it) and 2 of 3 (expected to break, reported honestly).

Paired seeded model, identical topologies all arms, NOT WAN/netem,
no hosts/cost. No WAN/95%/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only. Gate: docs/SIGNED-RTT-METRICS-GATE.md.
"""
import argparse, hashlib, hmac, json, random, statistics

DOMAIN = b"AEGIS/signed-rtt-metric/v1\x00"
MEASURERS = ("m0", "m1", "m2")
QUORUM = 2
EPOCH = 100
MAX_EPOCH_AGE = 2
REPORT_BYTES = 8 + 8 + 8 + 16  # ids/epoch/rtt + truncated tag, model

def _key(measurer):
    # Model keys only; production measurer keys are operator-managed.
    return hashlib.sha256(b"model-measurer-key\x00" + measurer.encode()).digest()

def sign(measurer, relay, rtt_ms, epoch):
    body = f"{measurer}|{relay}|{rtt_ms:.3f}|{epoch}".encode()
    tag = hmac.new(_key(measurer), DOMAIN + body, hashlib.sha256).hexdigest()[:32]
    return {"measurer": measurer, "relay": relay, "rtt_ms": round(rtt_ms, 3),
            "epoch": epoch, "tag": tag}

class Verifier:
    """Fail-closed verifier with persistent replay high-water marks.

    state: {(measurer, relay): (epoch, rtt_ms)} -- caller persists it
    (JSON-serializable via export_state) so replay protection
    survives restart; in-memory only here, labelled as such.
    """
    def __init__(self, state=None):
        self.state = dict(state or {})
        self.rejected = {}

    def _reject(self, why):
        self.rejected[why] = self.rejected.get(why, 0) + 1
        return None

    def accept(self, report, now_epoch=EPOCH):
        if not isinstance(report, dict) or set(report) != {
                "measurer", "relay", "rtt_ms", "epoch", "tag"}:
            return self._reject("schema")
        m, relay, rtt, epoch, tag = (report["measurer"], report["relay"],
                                     report["rtt_ms"], report["epoch"],
                                     report["tag"])
        if m not in MEASURERS:
            return self._reject("unknown_measurer")  # incl. relay self-sign
        if (not isinstance(epoch, int) or isinstance(epoch, bool)
                or not isinstance(rtt, (int, float)) or isinstance(rtt, bool)
                or not 0 <= rtt <= 60000):
            return self._reject("schema")
        if epoch > now_epoch or now_epoch - epoch > MAX_EPOCH_AGE:
            return self._reject("stale_or_future")
        expect = sign(m, relay, float(rtt), epoch)["tag"]
        if not isinstance(tag, str) or not hmac.compare_digest(tag, expect):
            return self._reject("bad_tag")  # tampered rtt/epoch/relay
        seen = self.state.get((m, relay))
        if seen is not None:
            if epoch < seen[0]:
                return self._reject("replay_old_epoch")
            if epoch == seen[0] and float(rtt) != seen[1]:
                return self._reject("same_epoch_conflict")
        self.state[(m, relay)] = (epoch, float(rtt))
        return float(rtt)

    def relay_rtt(self, reports, relay, now_epoch=EPOCH):
        """Median of >=QUORUM distinct measurers, else None (fail closed:
        caller falls back to geometry estimate, never to self-report)."""
        vals = {}
        for r in reports:
            if isinstance(r, dict) and r.get("relay") == relay:
                v = self.accept(r, now_epoch)
                if v is not None:
                    vals[r["measurer"]] = v
        if len(vals) < QUORUM:
            return None
        return statistics.median(vals.values())

def topology(rng, attacker_true=90.0):
    """12 middles + 12 exits. Honest true RTT = floor * U(1.3, 2.2)
    (honest model of prior harness), floor U(20, 50) ms. Attacker per
    role: geographically close (floor 18 ms) but congested/slow in
    truth (true 90 ms = floor * 5); self-reporting at floor is
    physically plausible and passes floor-drop. Baseline capture
    (honest reports) is measured, not assumed."""
    relays = []
    for role in ("middle", "exit"):
        for i in range(11):
            floor = rng.uniform(20, 50)
            relays.append({"id": f"{role}{i}", "role": role, "floor": floor,
                           "true": floor * rng.uniform(1.3, 2.2),
                           "attacker": False})
        relays.append({"id": f"{role}-attacker", "role": role, "floor": 18.0,
                       "true": attacker_true, "attacker": True})
    return relays

def pick(relays, cost):
    """cost(relay)->ms or None (unknown: geometry estimate floor*2.5+12,
    same fallback shape as route_selection unknown-link estimate)."""
    best = {}
    for role in ("middle", "exit"):
        cand = [(cost(r) if cost(r) is not None else r["floor"] * 2.5 + 12, r)
                for r in relays if r["role"] == role]
        best[role] = min(cand, key=lambda x: (x[0], x[1]["id"]))[1]
    return best["middle"]["attacker"] or best["exit"]["attacker"]

def run(trials=400, seed=20261217, attacker_true=90.0):
    arms = ("honest_self", "forged_self", "signed", "signed_collude1",
            "signed_collude2")
    capture = {a: 0 for a in arms}
    honest_rejected = honest_total = 0
    for t in range(trials):
        rng = random.Random(seed + t)
        relays = topology(rng, attacker_true)
        # Identical topology/noise all arms (paired).
        noise = {(m, r["id"]): rng.gauss(0, 0.03) for m in MEASURERS
                 for r in relays}
        capture["honest_self"] += pick(relays, lambda r: r["true"])
        # Attacker self-reports at floor (plausible, passes floor-drop).
        capture["forged_self"] += pick(
            relays, lambda r: r["floor"] if r["attacker"] else r["true"])
        for arm, colluders in (("signed", 0), ("signed_collude1", 1),
                               ("signed_collude2", 2)):
            verifier = Verifier()
            reports = []
            for r in relays:
                for m in MEASURERS:
                    measured = r["true"] * (1 + noise[(m, r["id"])])
                    if r["attacker"] and MEASURERS.index(m) < colluders:
                        measured = r["floor"]  # colluding measurer lies low
                    reports.append(sign(m, r["id"], measured, EPOCH))
            costs = {r["id"]: verifier.relay_rtt(reports, r["id"])
                     for r in relays}
            if arm == "signed":
                honest_total += len(relays)
                honest_rejected += sum(1 for v in costs.values() if v is None)
            capture[arm] += pick(relays, lambda r: costs[r["id"]])
    return {"trials": trials,
            "capture": {a: round(capture[a] / trials, 4) for a in arms},
            "honest_relay_rejected": honest_rejected,
            "honest_relay_total": honest_total,
            "report_bytes_model": REPORT_BYTES,
            "reports_per_relay": len(MEASURERS)}

def forgery_battery():
    """Every forgery class must be rejected; genuine accepted."""
    v = Verifier()
    genuine = sign("m0", "middle0", 42.0, EPOCH)
    assert v.accept(genuine) == 42.0
    cases = {
        "tampered_rtt": {**genuine, "rtt_ms": 1.0},
        "tampered_epoch": {**genuine, "epoch": EPOCH + 1},
        "relay_self_sign": sign("middle0", "middle0", 1.0, EPOCH),
        "unknown_measurer": sign("mallory", "middle0", 1.0, EPOCH),
        "stale": sign("m1", "middle0", 1.0, EPOCH - MAX_EPOCH_AGE - 1),
        "future": sign("m1", "middle0", 1.0, EPOCH + 1),
        "same_epoch_conflict": sign("m0", "middle0", 2.0, EPOCH),
        "schema_extra": {**genuine, "extra": 1},
    }
    for name, report in cases.items():
        assert v.accept(report) is None, name
    # Replay: advance epoch, then replay the older genuine report.
    assert v.accept(sign("m0", "middle0", 43.0, EPOCH + 1),
                    now_epoch=EPOCH + 1) == 43.0
    assert v.accept(genuine, now_epoch=EPOCH + 1) is None
    # Quorum: one measurer alone never suffices.
    v2 = Verifier()
    assert v2.relay_rtt([sign("m0", "x", 1.0, EPOCH)], "x") is None
    assert v2.relay_rtt([sign("m0", "x", 1.0, EPOCH),
                         sign("m1", "x", 12.0, EPOCH)], "x") == 6.5
    return v.rejected

def gate(res):
    c = res["capture"]
    return (c["forged_self"] >= 3 * max(c["honest_self"], 0.01)
            and c["signed"] <= c["honest_self"] + 0.03
            and c["signed_collude1"] <= c["honest_self"] + 0.05
            and res["honest_relay_rejected"] == 0)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--trials", type=int, default=400)
    a = ap.parse_args()
    res = run(trials=a.trials)
    print(json.dumps(res, indent=1))
    for true_ms in (30.0, 45.0, 60.0, 90.0):
        s = run(trials=200, attacker_true=true_ms)["capture"]
        print(f"attacker_true={true_ms:.0f}ms honest={s['honest_self']} "
              f"forged={s['forged_self']} signed={s['signed']} "
              f"collude1={s['signed_collude1']} collude2={s['signed_collude2']}")
    print("forgery rejections:", forgery_battery())
    print("GATE", "PASS" if gate(res) else "FAIL")
    if a.selftest:
        assert gate(res) and run() == res  # determinism
        print("SELFTEST PASS")
