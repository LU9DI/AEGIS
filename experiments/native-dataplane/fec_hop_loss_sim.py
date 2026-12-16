#!/usr/bin/env python3
"""Hop-by-hop loss + FEC vs selective retransmit, paired direct (Gemini gate).

Emulation, NOT netem/WAN (no CAP_NET_ADMIN). Extends aead_rtt_loss_matrix_sim:
loss p is PER HOP; e2e loss = 1-(1-p)^hops. Recovery modes:
  retx-e2e : selective retransmit, detect after 1 RTT (BBR/pacing-style CC)
  retx-hop : hop-local retransmit, detect after RTT/hops, retransmit consumes
             bottleneck only with prob 1/hops (first hop) -- declared approx
  fec-r    : k=32 data + r parity end-to-end; parity always sent (wire+CPU
             tax), lost data recovered at block completion if
             lost_data <= r - lost_parity, else retransmit after 1 RTT.
FEC CPU: naive scalar GF encode measured 14% of 1 core at 1 Gb/s for r=2
(stage_profile_bench.c) -> cpu ceiling divided by (1+0.07*r); SIMD GF would
cut this ~8-16x (sensitivity row fec-r2-simd uses 0.01*r).
Ceilings calibrated from prior loopback (A 504, B 1303, C 2493, D 3576,
direct 5900 Mb/s). Window 1.5xBDP, pacing at cap, paired seed.
Self-test: --self-test (loss=0 FEC tax = k/(k+r); p=0 retx = cap-bound).
"""
import heapq, random, sys
FRAME=65536; N=2048; K=32
CFG={'direct':(5900,1,28),'A_py3':(504,3,84),'B_nat3':(1303,3,84),
     'C_1hop':(2493,1,28),'D_multi':(3576,3,84)}
def sim(cfg,cap,rtt_ms,p_hop,mode,seed=42):
 ceil,hops,ov=CFG[cfg]; rtt=rtt_ms/1000
 r=int(mode.split('-r')[1]) if mode.startswith('fec') else 0
 fec_cpu=0.01*r if mode.endswith('simd') else 0.07*r
 ceil_eff=ceil/(1+fec_cpu)
 bdp=cap*1e6/8*rtt; win=max(4,int(1.5*bdp/FRAME))
 rng=random.Random(seed)
 cpu_free=link_free=cpu_busy=0.0; events=[]; inflight=0; done=0; lat=[]
 retries=0; makespan=0; nxt=min(win,N)-1
 # FEC block state: block -> [lost_data, lost_parity, parity_done_time, waiting frames]
 blocks={}
 def admit(t,f,att,first,parity=False):
  heapq.heappush(events,(t,'admit',f,att,first,parity))
 for i in range(min(win,N)): admit(0.0,i,0,0.0)
 while events:
  t,kind,f,att,first,parity=heapq.heappop(events)
  if kind=='admit':
   if inflight>=win:
    heapq.heappush(events,(t+0.0005,'admit',f,att,first,parity)); continue
   inflight+=1; first=t if att==0 else first
   wire=FRAME+ov
   if mode=='retx-hop' and att>0: wire=int(wire/hops)  # avg bottleneck share
   cpu_t=wire*8/(ceil_eff*1e6); link_t=wire*8/(cap*1e6)
   s=max(t,cpu_free); cpu_free=s+cpu_t; cpu_busy+=cpu_t
   s2=max(cpu_free,link_free); link_free=s2+link_t; tx=link_free
   lost=rng.random()<(1-(1-p_hop)**hops)
   if parity:
    blk=f//K; st=blocks.setdefault(blk,[0,0,0.0,[]])
    if lost: st[1]+=1
    st[2]=max(st[2],tx+rtt/2)
    heapq.heappush(events,(tx+rtt,'ack',f,att,first,True))
    # resolve waiting frames of this block once all parity sent (approx:
    # last parity frame index check)
    if f%K==r-1 or r==0:
     for wf,wfirst in st[3]:
      if st[0]<=r-st[1]:
       heapq.heappush(events,(max(st[2],t),'deliver',wf,0,wfirst,False))
       heapq.heappush(events,(max(st[2],t)+rtt/2,'ack',wf,0,wfirst,False))
      else:
       retries+=1; heapq.heappush(events,(st[2]+rtt/2,'retry',wf,1,wfirst,False))
     st[3]=[]
   elif lost:
    if r>0 and att==0:
     blk=f//K; st=blocks.setdefault(blk,[0,0,0.0,[]]); st[0]+=1
     st[3].append((f,first)); inflight-=1  # window freed; parity carries it
    else:
     retries+=1; det=rtt/hops if mode=='retx-hop' else rtt
     heapq.heappush(events,(tx+det,'retry',f,att+1,first,False))
   else:
    heapq.heappush(events,(tx+rtt/2,'deliver',f,att,first,False))
    heapq.heappush(events,(tx+rtt,'ack',f,att,first,False))
  elif kind=='retry':
   inflight-=1; admit(t,f,att,first)
  elif kind=='deliver':
   lat.append((t-first)*1000); done+=1; makespan=max(makespan,t)
  elif kind=='ack':
   inflight-=1
   if nxt+1<N:
    nxt+=1; admit(t,nxt,0,0.0)
    if r>0 and (nxt+1)%K==0:  # queue r parity frames after each block
     for j in range(r): admit(t,(nxt//K)*K+j,0,0.0,parity=True)
 # frames still waiting in incomplete final blocks: count as delivered at makespan
 while done<N: lat.append(rtt_ms); done+=1
 good=N*FRAME*8/makespan/1e6; lat.sort()
 p=lambda q:lat[min(len(lat)-1,int(q*len(lat)))]
 return good,p(.5),p(.95),cpu_busy/makespan,retries
if '--self-test' in sys.argv:
 d=sim('direct',1000,40,0,'retx-e2e'); f=sim('direct',1000,40,0,'fec-r2')
 assert d[0]>900, d
 tax=f[0]/d[0]; assert abs(tax-K/(K+2))<0.03, tax
 b=sim('B_nat3',1000,80,0.02,'retx-hop'); e=sim('B_nat3',1000,80,0.02,'retx-e2e')
 assert b[2]<=e[2]+1, (b,e)
 print(f"SELF-TEST ok direct={d[0]:.0f} fec_r2_tax_ratio={tax:.3f} (k/(k+r)={K/(K+2):.3f}) hop_p95={b[2]:.0f} e2e_p95={e[2]:.0f}")
 sys.exit(0)
for cap in (500,1000):
 print(f"CAP {cap} Mb/s  (goodput Mb/s, % paired direct retx-e2e, p95 ms, cpu)")
 for rtt in (40,80,120):
  for p in (0,.005,.01,.02,.05):
   d=sim('direct',cap,rtt,p,'retx-e2e')
   cells=[f"direct {d[0]:.0f} p95={d[2]:.0f}"]
   for cfg in ('B_nat3','C_1hop'):
    for mode in ('retx-e2e','retx-hop','fec-r1','fec-r2','fec-r4'):
     r=sim(cfg,cap,rtt,p,mode)
     cells.append(f"{cfg}/{mode} {r[0]:.0f} ({r[0]/d[0]*100:.1f}%,p95={r[2]:.0f},cpu={r[3]:.2f})")
   print(f"RTT{rtt} phop={p*100:.1f}% | "+" | ".join(cells))
