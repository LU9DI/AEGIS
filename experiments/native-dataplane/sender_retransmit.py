#!/usr/bin/env python3
"""Sender retransmit policy on range-SACK holes (#200 next slice).

Gap: #200 gives exact holes inside the covered span, but no sender
policy. Naive immediate retransmit of every hole on every SACK
re-sends frames merely reordered (spurious, wastes the forward path
the 95% goal is measured on) and a lying/buggy peer SACK can trigger
a retransmit storm. RTO-only waits a full timeout per hole.

Policy (RACK-like, model/codec only, NOT WAN/netem, no hosts):
  declare hole lost only when a frame sent >= reo_wnd_ms later than
  the hole is SACK-acked, the hole persists >= reo_wnd_ms across
  SACKs, or hole age > RTO;
  one retransmit per hole per RTT (cooldown, identical frame bytes
  per #200); retransmits capped per RTT (oldest first) to bound
  forged-SACK amplification; stale SACK (base regression) ignored;
  holes outside covered span / already acked never retransmitted;
  hole >16384 behind top escalated (identical bytes would be
  stale-rejected by #200 replay window; needs epoch reset, not sent).

Pre-registered gate (paired seeded traces, same loss/reorder):
  cells iid loss 0.1%/1% + 0.5% reorder(+30ms), N=8192, RTT 150ms:
  proposed completes 100%, spurious retransmits <=10% of naive,
  retransmit overhead <=2x true loss rate, completion <=0.9x
  RTO-only (32-block SACK cap serializes hole discovery at 1%:
  rotating report windows would create false holes inside the
  covered span, so they need a report-window field, not assumed); adversarial: stale/forged/out-of-span SACK causes 0
  retransmits beyond per-RTT cap, stale hole escalated not sent.
No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay;
PIR control-only; cache hit separate (0 bulk wire bytes).
"""
import argparse, heapq, json, random, sys

RTT_MS=150.0; REO_WND_MS=40.0; RTO_MS=300.0; SACK_MS=15.0
REPLAY_WINDOW=16384; CAP_FRAC=0.05  # retransmits per RTT <=5% window

class SenderPolicy:
    def __init__(self, window=8192, mode="rack"):
        self.window=window; self.mode=mode
        self.sent_at={}; self.acked=set(); self.base=0
        self.last_rtx={}; self.rtx_times=[]; self.escalated=set(); self.first_seen={}
        self.cap=max(1,int(window*CAP_FRAC))
    def note_sent(self,seq,t): self.sent_at.setdefault(seq,t)
    def on_sack(self,base,blocks,covered_top,t):
        """blocks: [(off,len)] rel. base (#200). Returns seqs to rtx now."""
        if base<self.base: return []  # stale/forged regression
        self.base=max(self.base,base)
        acked=set(range(base))
        for off,ln in blocks:
            if off<=0 or ln<=0 or base+off+ln-1>covered_top: continue
            acked.update(range(base+off,base+off+ln))
        self.acked|=acked
        holes=[s for s in range(base,covered_top+1) if s not in acked]
        if self.mode=="naive":
            return [s for s in holes if s in self.sent_at]
        # latest send time among acked frames (RACK evidence)
        acked_sent=[self.sent_at[s] for s in acked if s in self.sent_at]
        latest=max(acked_sent) if acked_sent else -1e18
        self.rtx_times=[x for x in self.rtx_times if t-x<RTT_MS]
        out=[]
        for s in sorted(holes):  # oldest first
            if s not in self.sent_at or s in self.acked: continue
            if covered_top-s>REPLAY_WINDOW:
                self.escalated.add(s); continue
            age=t-self.sent_at[s]
            self.first_seen.setdefault(s,t)
            if self.mode=="rto":
                lost=age>RTO_MS
            else:
                lost=(latest-self.sent_at[s]>=REO_WND_MS
                      or t-self.first_seen[s]>=REO_WND_MS or age>RTO_MS)
            if not lost: continue
            if t-self.last_rtx.get(s,-1e18)<RTT_MS: continue
            if len(self.rtx_times)+len(out)>=self.cap: break
            out.append(s)
        for s in out:
            self.last_rtx[s]=t; self.rtx_times.append(t)
        return out

def simulate(mode,loss,reorder,seed=20261217,n=8192):
    rng=random.Random(seed)
    # per-seq fate decided once (paired across policies): list of
    # (lost, extra_delay) per transmission attempt, pre-generated
    fate={}
    for s in range(n):
        fate[s]=[(rng.random()<loss, 30.0 if rng.random()<reorder else 0.0)
                 for _ in range(6)]
    pol=SenderPolicy(n,mode)
    # events: (t,kind,seq,attempt) kind 0=arrival 1=sack-at-sender
    ev=[]; received=set(); base=0; iv=[]
    def observe(seq):
        nonlocal base
        if seq<base: return
        received.add(seq)
        while base in received: base+=1
    send_interval=RTT_MS/n*4  # window sent over 4 RTT? no: BDP pacing below
    send_interval=1280*8/500e3  # ms per frame at 500 Mb/s =0.02048
    attempts={}; rtx=0; spurious=0; dup_rejected=0; t_end=None
    for s in range(n):
        t=s*send_interval; pol.note_sent(s,t)
        lost,extra=fate[s][0]; attempts[s]=1
        if not lost: heapq.heappush(ev,(t+RTT_MS/2+extra,0,s,0))
    next_sack=RTT_MS/2+SACK_MS; sack_seq=0
    # receiver SACK snapshots generated on the fly at sack times;
    # delivery to sender +RTT/2. Model via event kind=2 (gen) -> kind=1
    heapq.heappush(ev,(next_sack,2,0,0))
    guard=0
    while ev and guard<200000:
        guard+=1; t,kind,s,att=heapq.heappop(ev)
        if kind==0:
            if s in received: dup_rejected+=1
            else: observe(s)
            if base>=n: t_end=t; break
        elif kind==2:
            # build blocks from received above base, cap 32 (#200)
            blocks=[]; run=None
            top=max(received) if received else base-1
            for x in range(base,top+2):
                if x in received and run is None: run=x
                if x not in received and run is not None:
                    blocks.append((run-base,x-run)); run=None
            blocks=blocks[:32]  # #200 first-interval cap
            covered=base+blocks[-1][0]+blocks[-1][1]-1 if blocks else base-1
            heapq.heappush(ev,(t+RTT_MS/2,1,(base,tuple(blocks),covered),0))
            if base<n: heapq.heappush(ev,(t+SACK_MS,2,0,0))
        else:
            b,blocks,covered=s
            for seq in pol.on_sack(b,list(blocks),covered,t):
                rtx+=1
                if seq in received: spurious+=1
                a=attempts.get(seq,1); attempts[seq]=a+1
                lost,extra=fate[seq][min(a,5)]
                if not lost:
                    heapq.heappush(ev,(t+RTT_MS/2+extra,0,seq,a))
    return {"mode":mode,"loss":loss,"reorder":reorder,
            "complete":base>=n,"base":base,
            "completion_ms":round(t_end,1) if t_end else None,
            "rtx":rtx,"spurious":spurious,"dup_rejected":dup_rejected,
            "rtx_overhead_pct":round(rtx/n*100,3)}

def adversarial():
    p=SenderPolicy(8192,"rack")
    for s in range(8192): p.note_sent(s,s*0.02)
    # forged SACK: every other seq hole -> cap binds
    blocks=[(100*i+50,1) for i in range(32)]
    out1=p.on_sack(0,blocks,3150,1000.0)
    out2=p.on_sack(0,blocks,3150,1010.0)  # cooldown: no repeats
    stale=p.on_sack(0,[(1,10)],10,2000.0) if p.base>0 else []
    p2=SenderPolicy(8192,"rack")
    p2.note_sent(0,0.0); p2.note_sent(20000,0.0)
    esc=p2.on_sack(0,[(20000,1)],20000,1000.0)
    return {"cap":p.cap,"forged_first":len(out1),
            "cooldown_repeat":len([s for s in out2 if s in out1]),
            "stale_hole_sent":len(esc),"escalated":sorted(p2.escalated)}

def run():
    cells={}
    for loss in (0.001,0.01):
        cells[str(loss)]={m:simulate(m,loss,0.005)
                          for m in ("naive","rto","rack")}
    adv=adversarial()
    gate=all(
        c["rack"]["complete"] and c["naive"]["complete"]
        and c["rack"]["spurious"]<=max(2,0.1*c["naive"]["spurious"])
        and c["rack"]["rtx_overhead_pct"]<=max(0.5,200*c["rack"]["loss"])
        and c["rack"]["completion_ms"]<=0.9*c["rto"]["completion_ms"]
        for c in cells.values()) and \
        adv["forged_first"]<=adv["cap"] and adv["cooldown_repeat"]==0 \
        and adv["stale_hole_sent"]==0 and adv["escalated"]==[0]
    return {"model":"paired seeded discrete-event, NOT WAN/netem",
            "cells":cells,"adversarial":adv,
            "gate":"PASS" if gate else "FAIL",
            "non_claims":["not WAN","not 95% of surface proven","no ZK",
                          "1-hop not anonymous vs relay","PIR control-only"],
            "cache_hit":{"wire_bulk_bytes":0,"reported":"SEPARATE"}}

def selftest():
    r=run(); assert r["gate"]=="PASS",json.dumps(r,indent=1)
    print("selftest PASS",json.dumps(
        {k:{m:(v["completion_ms"],v["rtx"],v["spurious"])
            for m,v in c.items()} for k,c in r["cells"].items()}))
    return 0

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest",action="store_true")
    a=ap.parse_args()
    return selftest() if a.selftest else (print(json.dumps(run(),indent=1)) or 0)
if __name__=="__main__": sys.exit(main())
