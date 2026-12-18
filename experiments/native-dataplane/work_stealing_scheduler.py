"""Opt-in work-stealing scheduler for parallel bulk workers.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller owns the worker
queues (e.g. parallel chunk fetch/verify workers on the one-hop bulk path,
statically partitioned by range) and asks this module only whether an idle
worker should steal not-yet-started tasks from a busier peer, and how many.

Problem: static partitioning is only as balanced as the cost estimates made
at assignment time. Chunk costs vary (size, cache state, replica speed), so
one worker can hold most of the remaining work while peers idle -- the tail
decides the makespan. Neighbours bound other things: DRR (night34) and the
urgency scheduler (night44) order dispatch from a *shared* queue, P2C
(night51) chooses a replica at dispatch time, adaptive concurrency
(night49) and bulkhead (night71) bound how much runs at once, hedged
requests (night60) duplicate a slow request, the straggler policy (night10)
completes PIR queries first-k. None rebalances work *already assigned* to a
per-worker queue after costs turn out skewed. Grep of the night1-72
manifests for ``work.?steal`` finds no slice; no slice implements it.

Decision, when enabled (fail-closed):
- Construction requires ``authenticated_control=True`` and every ``decide``
  call requires ``authenticated=True`` plus a queue snapshot (remaining
  not-yet-started task costs per worker). The snapshot drives the steal, so
  forged feedback must not manufacture steals (thrash / queue stripping):
  unauthenticated calls are refused, counted, and steal nothing.
- Only an idle thief (empty queue) may steal, only from the tail of a
  victim queue (furthest from starting, least cache-warm), never the
  victim's last queued task, and only the count that best balances stolen
  vs remaining cost. A steal must clear a gain gate: estimated makespan
  gain ``victim_total - max(remaining, stolen + overhead)`` must be at
  least ``min_gain_factor * steal_overhead_s``. A per-thief cooldown bounds
  steal frequency. Ties break deterministically (largest victim total,
  then smallest worker id; smallest count at equal gain).
- Malformed snapshots/config/time raise ValueError when enabled.

Default ``enabled=False`` is exact legacy: static partition, an idle worker
stays idle, every input ignored (including malformed config/snapshot), no
counters kept.

Known costs, modelled below: stealing cannot split or preempt a single
huge task, so a one-task tail is unfixable here; the gain gate is only as
good as the overhead/cost estimates (underestimating steal overhead makes
tiny-task workloads strictly slower); a stale snapshot steals the wrong
count; and stolen tasks lose whatever locality the original assignment had.
Estimates must come from measured worker feedback, not from this file.
This decides steals only: it does not run, move, or authenticate tasks.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    kind: str = "legacy"  # legacy | steal | no_steal | refused
    victim: object = None
    count: int = 0
    stolen_cost_s: float = 0.0
    reason: str = ""


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _finite(x) -> bool:
    return (not isinstance(x, bool) and isinstance(x, (int, float))
            and math.isfinite(x))


class WorkStealingScheduler:
    def __init__(self, enabled=False, authenticated_control=False,
                 steal_overhead_s=0.005, min_gain_factor=2.0,
                 cooldown_s=0.02):
        self.enabled = bool(enabled)
        self.steal_overhead_s = steal_overhead_s
        self.min_gain_factor = min_gain_factor
        self.cooldown_s = cooldown_s
        self.decisions = 0
        self.refused = 0
        self.steals = 0
        self.tasks_stolen = 0
        self._last_steal = {}
        self._last_now = None
        if not self.enabled:
            return  # legacy: config ignored entirely, even malformed
        if authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        if not _finite(steal_overhead_s) or steal_overhead_s < 0:
            raise ValueError("steal_overhead_s must be finite and >= 0")
        if not _finite(min_gain_factor) or min_gain_factor < 1:
            raise ValueError("min_gain_factor must be finite and >= 1")
        if not _finite(cooldown_s) or cooldown_s < 0:
            raise ValueError("cooldown_s must be finite and >= 0")

    def decide(self, thief, queues, now_s, authenticated=False):
        if not self.enabled:
            return Decision(kind="legacy")
        if authenticated is not True:
            self.refused += 1
            return Decision(kind="refused", reason="unauthenticated")
        if not _is_int(thief) or thief < 0:
            raise ValueError("thief must be a non-negative int worker id")
        if not _finite(now_s) or now_s < 0:
            raise ValueError("now_s must be finite and >= 0")
        if self._last_now is not None and now_s < self._last_now:
            raise ValueError("now_s must be monotonic")
        self._last_now = now_s
        if not isinstance(queues, dict) or thief not in queues:
            raise ValueError("queues must be a dict containing the thief")
        clean = {}
        for worker, costs in queues.items():
            if not _is_int(worker) or worker < 0:
                raise ValueError("worker ids must be non-negative ints")
            try:
                items = list(costs)
            except TypeError:
                raise ValueError("each queue must be an iterable of costs")
            for c in items:
                if not _finite(c) or c < 0:
                    raise ValueError("task costs must be finite and >= 0")
            clean[worker] = [float(c) for c in items]
        self.decisions += 1
        if clean[thief]:
            return Decision(kind="no_steal", reason="thief_busy")
        last = self._last_steal.get(thief)
        if last is not None and now_s - last < self.cooldown_s:
            return Decision(kind="no_steal", reason="cooldown")
        victims = sorted(
            ((sum(q), w) for w, q in clean.items() if w != thief and len(q) >= 2),
            key=lambda t: (-t[0], t[1]))
        for total, victim in victims:
            queue = clean[victim]
            best = None  # (gain, -count, count, stolen)
            stolen = 0.0
            # Steal a tail suffix; victim always keeps >= 1 queued task.
            for count in range(1, len(queue)):
                stolen += queue[-count]
                remaining = total - stolen
                gain = total - max(remaining, stolen + self.steal_overhead_s)
                cand = (gain, -count, count, stolen)
                if best is None or cand > best:
                    best = cand
            gain, _, count, stolen = best
            if gain >= self.min_gain_factor * self.steal_overhead_s and gain > 0:
                self._last_steal[thief] = now_s
                self.steals += 1
                self.tasks_stolen += count
                return Decision(kind="steal", victim=victim, count=count,
                                stolen_cost_s=stolen, reason="gain_gate_passed")
        return Decision(kind="no_steal", reason="insufficient_gain")


def _simulate(tasks, workers, scheduler, true_overhead_s, stale=False):
    """Discrete-event makespan. Declared model, not a measurement.

    Static contiguous partition (equal task counts per worker). Workers run
    their queue FIFO, non-preemptively. An idle worker asks the scheduler;
    a steal moves tail tasks (paying true_overhead_s before starting).
    ``stale`` decides from the initial snapshot instead of the live queues.
    """
    per = -(-len(tasks) // workers)
    queues = {w: list(tasks[w * per:(w + 1) * per]) for w in range(workers)}
    initial = {w: list(q) for w, q in queues.items()}
    # time[w]: when w finishes its current task (or became idle).
    time = {}
    for w in range(workers):
        time[w] = queues[w].pop(0) if queues[w] else 0.0
    done = set()
    steals = 0
    while len(done) < workers:
        w = min((x for x in range(workers) if x not in done),
                key=lambda x: (time[x], x))
        now = time[w]
        if queues[w]:
            time[w] = now + queues[w].pop(0)
            continue
        if stale:  # thief known idle; victim queues are the stale initial ones
            snapshot = {x: list(q) for x, q in initial.items()}
            snapshot[w] = []
        else:
            snapshot = queues
        d = scheduler.decide(w, snapshot, now, authenticated=True)
        if d.kind == "steal" and queues[d.victim]:
            take = min(d.count, len(queues[d.victim]))
            moved = queues[d.victim][-take:]
            del queues[d.victim][-take:]
            steals += 1
            queues[w] = moved[1:]
            time[w] = now + true_overhead_s + moved[0]
        elif d.kind == "no_steal" and d.reason == "cooldown":
            time[w] = now + scheduler.cooldown_s  # retry after cooldown
        else:
            done.add(w)
    return {"makespan_s": round(max(time.values()), 4), "steals": steals}


def run_paired_model(seed=20261218):
    """Seeded paired model, labelled emulation -- not WAN evidence."""
    workers = 8
    scenarios = {}
    rng = random.Random(f"{seed}:skewed")
    skewed_raw = [rng.lognormvariate(-4.6, 1.2) for _ in range(400)]
    skewed = sorted(skewed_raw, reverse=True)
    rng = random.Random(f"{seed}:uniform")
    uniform = [rng.uniform(0.009, 0.011) for _ in range(400)]
    rng = random.Random(f"{seed}:tiny")
    tiny = [rng.uniform(0.0001, 0.0003) for _ in range(4000)]
    huge_tail = [0.01] * 56 + [2.0]  # one unsplittable task, last block
    quiet = [0.01] * 16
    # name: (tasks, planner_overhead, true_overhead, stale)
    specs = {
        "skewed_sorted_partition": (skewed, 0.005, 0.005, False),
        "skewed_random_order": (skewed_raw, 0.005, 0.005, False),
        "uniform_costs": (uniform, 0.005, 0.005, False),
        "tiny_tasks_overhead_underestimated": (tiny, 0.0001, 0.005, False),
        "skewed_stale_snapshot": (skewed, 0.005, 0.005, True),
        "single_huge_tail_task": (huge_tail, 0.005, 0.005, False),
        "quiet_balanced": (quiet, 0.005, 0.005, False),
    }
    for name, (tasks, est_oh, true_oh, stale) in specs.items():
        legacy = _simulate(tasks, workers, WorkStealingScheduler(),
                           true_oh, stale=stale)
        sched = WorkStealingScheduler(enabled=True,
                                      authenticated_control=True,
                                      steal_overhead_s=est_oh)
        stealing = _simulate(tasks, workers, sched, true_oh, stale=stale)
        scenarios[name] = {
            "tasks": len(tasks), "workers": workers,
            "legacy_s": legacy["makespan_s"],
            "stealing_s": stealing["makespan_s"],
            "steals": stealing["steals"],
            "ratio": round(stealing["makespan_s"] / legacy["makespan_s"], 4),
        }
    return scenarios


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
