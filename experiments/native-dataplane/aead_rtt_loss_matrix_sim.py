import heapq, random, statistics
FRAME=65536; N=2048
CFG={'direct':(5900,28),'A_py3':(504,84),'B_nat3':(1303,84),'C_1hop':(2493,28),'D_multi':(3576,84)}
def sim(cfg,cap,rtt_ms,loss,seed=42):
 ceil,ov=CFG[cfg]; rtt=rtt_ms/1000
 bdp=cap*1e6/8*rtt; win=max(4,int(1.5*bdp/FRAME))
 rng=random.Random(seed)  # paired: same loss draws sequence per attempt index order approx
 # resources: cpu/stack server, link server; window tokens returned on ack (rtt after delivery) or loss detect (rtt)
 cpu_free=0.0; link_free=0.0; cpu_busy=0.0
 # pending admissions: heap of (ready_time, frame, attempt, first_admit)
 events=[]; inflight=0; nxt=0; done=0; lat=[]; retries=0; makespan=0
 # attempt scheduling function via event loop
 nxt=min(win,N)-1
 for i in range(min(win,N)): heapq.heappush(events,(0.0,'admit',i,0,0.0))
 admitted={}
 while events:
  t,kind,f,att,first=heapq.heappop(events)
  if kind=='admit':
   if inflight>=win:
    heapq.heappush(events,(t+0.0005,'admit',f,att,first)); continue
   inflight+=1; first=t if att==0 else first
   wire=FRAME+ov
   cpu_t=wire*8/(ceil*1e6); link_t=wire*8/(cap*1e6)
   s=max(t,cpu_free); cpu_free=s+cpu_t; cpu_busy+=cpu_t
   s2=max(cpu_free,link_free); link_free=s2+link_t; tx_end=link_free
   lost=rng.random()<loss
   if lost:
    retries+=1; heapq.heappush(events,(tx_end+rtt,'retry',f,att+1,first))
   else:
    heapq.heappush(events,(tx_end+rtt/2,'deliver',f,att,first))
    heapq.heappush(events,(tx_end+rtt,'ack',f,att,first))
  elif kind=='retry':
   inflight-=1; heapq.heappush(events,(t,'admit',f,att,first))
  elif kind=='deliver':
   lat.append((t-first)*1000); done+=1; makespan=max(makespan,t)
  elif kind=='ack':
   inflight-=1
   if nxt+1<N: nxt+=1; heapq.heappush(events,(t,'admit',nxt,0,0.0))
 # initial: only frame0 admitted; acks admit rest. But window underfilled at start only.
 good=N*FRAME*8/makespan/1e6
 lat.sort(); p=lambda q:lat[min(len(lat)-1,int(q*len(lat)))]
 return good,p(.5),p(.95),cpu_busy/makespan,retries,win
for cap in (500,1000):
 print(f"CAP {cap} Mb/s")
 for rtt in (40,80,120):
  for loss in (0,.005,.01,.02):
   d=sim('direct',cap,rtt,loss)
   row=[]
   for c in CFG:
    r=sim(c,cap,rtt,loss); row.append(f"{c} {r[0]:.0f} ({r[0]/d[0]*100:.1f}%,p50 {r[1]:.0f},p95 {r[2]:.0f},cpu {r[3]:.2f})")
   print(f"RTT{rtt} loss{loss*100:.1f}% win{d[5]} | "+" | ".join(row))
