// Clean-room AEGIS 95%-velocity alternatives benchmark (own code, not repo code).
// Arms: direct, 1/2/3-hop plain, 1/2/3-hop nested AES-256-GCM onion frames,
// frame sizes, multipath (parallel circuits), userspace WAN shaping
// (rate cap + ACK-delay/window), compression/delta, cache hit, PIR control.
package main

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var keys [3]cipher.AEAD

func init() {
	for i := 0; i < 3; i++ {
		k := sha256.Sum256([]byte(fmt.Sprintf("bench-key-%d", i)))
		b, _ := aes.NewCipher(k[:])
		keys[i], _ = cipher.NewGCM(b)
	}
}
func nonce(c uint64) []byte { n := make([]byte, 12); binary.BigEndian.PutUint64(n[4:], c); return n }

func listen() (net.Listener, string) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil { panic(e) }
	return l, l.Addr().String()
}

// sink: counts bytes; if ackEvery>0 sends cumulative ack (8B) per ackEvery, delayed ackDelay.
func sink(ackEvery int, ackDelay time.Duration) string {
	l, addr := listen()
	go func() {
		for {
			c, e := l.Accept(); if e != nil { return }
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256<<10); var total, since int64
				for {
					n, e := c.Read(buf); total += int64(n); since += int64(n)
					if ackEvery > 0 && since >= int64(ackEvery) {
						since = 0
						go func(t int64) { time.Sleep(ackDelay); var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(t)); c.Write(b[:]) }(total)
					}
					if e != nil { break }
				}
				var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(total)); c.Write(b[:])
			}(c)
		}
	}()
	return addr
}

// plain relay
func plainRelay(next string, bufSz int) string {
	l, addr := listen()
	go func() {
		for {
			c, e := l.Accept(); if e != nil { return }
			go func(c net.Conn) {
				defer c.Close()
				u, e := net.Dial("tcp", next); if e != nil { return }
				defer u.Close()
				go func() { io.CopyBuffer(u, c, make([]byte, bufSz)); if tc, ok := u.(*net.TCPConn); ok { tc.CloseWrite() } }()
				io.CopyBuffer(c, u, make([]byte, bufSz))
			}(c)
		}
	}()
	return addr
}

// AEAD relay peeling layer `layer`; last=true forwards plaintext stream to sink.
func aeadRelay(next string, layer int, last bool) string {
	l, addr := listen()
	go func() {
		for {
			c, e := l.Accept(); if e != nil { return }
			go func(c net.Conn) {
				defer c.Close()
				u, e := net.Dial("tcp", next); if e != nil { return }
				defer u.Close()
				go io.Copy(c, u) // ack path raw
				// NOTE reverse copy above would corrupt framing; instead handled by client reading ack only via plain sink ack forwarded raw.
				var ctr uint64; hdr := make([]byte, 4)
				for {
					if _, e := io.ReadFull(c, hdr); e != nil { break }
					n := binary.BigEndian.Uint32(hdr)
					ct := make([]byte, n)
					if _, e := io.ReadFull(c, ct); e != nil { break }
					pt, e := keys[layer].Open(nil, nonce(ctr), ct, nil); ctr++
					if e != nil { break }
					if last {
						u.Write(pt)
					} else {
						var h [4]byte; binary.BigEndian.PutUint32(h[:], uint32(len(pt)))
						u.Write(h[:]); u.Write(pt)
					}
				}
				if tc, ok := u.(*net.TCPConn); ok { tc.CloseWrite() }
			}(c)
		}
	}()
	return addr
}

type shaper struct { rateBps float64; start time.Time; sent int64 }
func (s *shaper) wait(n int) {
	if s.rateBps <= 0 { return }
	s.sent += int64(n)
	target := time.Duration(float64(s.sent) * 8 / s.rateBps * float64(time.Second))
	if d := time.Until(s.start.Add(target)); d > 0 { time.Sleep(d) }
}

// client transfer: mode plain|aead, hops layers nested, frame size, optional rate cap,
// optional in-flight window (requires ackEvery sink + reader goroutine).
func transfer(addr string, payload []byte, mode string, hops, frame int, rateMbps float64, window int) time.Duration {
	c, e := net.Dial("tcp", addr); if e != nil { panic(e) }
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok { tc.SetNoDelay(true) }
	var acked atomic.Int64; done := make(chan struct{})
	go func() {
		var b [8]byte
		for {
			if _, e := io.ReadFull(c, b[:]); e != nil { break }
			acked.Store(int64(binary.BigEndian.Uint64(b[:])))
		}
		close(done)
	}()
	sh := &shaper{rateBps: rateMbps * 1e6, start: time.Now()}
	t0 := time.Now(); var ctr [3]uint64; sentPlain := 0
	for off := 0; off < len(payload); {
		n := frame; if off+n > len(payload) { n = len(payload) - off }
		chunk := payload[off : off+n]
		if window > 0 {
			{ wt:=time.Now(); for int64(sentPlain+n)-acked.Load() > int64(window) { if time.Since(wt)>600*time.Millisecond { break }; time.Sleep(200 * time.Microsecond) } } // RTO reopen
		}
		if mode == "plain" {
			sh.wait(n); c.Write(chunk)
		} else {
			data := chunk
			for layer := hops - 1; layer >= 0; layer-- {
				data = keys[layer].Seal(nil, nonce(ctr[layer]), data, nil); ctr[layer]++
			}
			var h [4]byte; binary.BigEndian.PutUint32(h[:], uint32(len(data)))
			sh.wait(len(data) + 4); c.Write(h[:]); c.Write(data)
		}
		sentPlain += n; off += n
	}
	if tc, ok := c.(*net.TCPConn); ok { tc.CloseWrite() }
	<-done
	return time.Since(t0)
}

func median(ds []time.Duration) float64 {
	s := append([]time.Duration{}, ds...); sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2].Seconds()
}

type Result struct {
	Arm string `json:"arm"`; Mbps float64 `json:"mbps_median"`; PctDirect float64 `json:"pct_of_direct,omitempty"`; Note string `json:"note,omitempty"`
}


func sinkLoss(ackEvery int, ackDelay time.Duration, dropEvery int) string {
	l, addr := listen(); var counter atomic.Int64
	go func() {
		for {
			c, e := l.Accept(); if e != nil { return }
			go func(c net.Conn) {
				defer c.Close(); buf := make([]byte, 256<<10); var total, since int64
				for {
					n, e := c.Read(buf); total += int64(n); since += int64(n)
					if since >= int64(ackEvery) { since = 0
						if counter.Add(1)%int64(dropEvery) != 0 {
							go func(t int64) { time.Sleep(ackDelay); var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(t)); c.Write(b[:]) }(total)
						}
					}
					if e != nil { break }
				}
				var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(total)); c.Write(b[:])
			}(c)
		}
	}()
	return addr
}
func pingpong(hops, n int) [2]float64 {
	l, addr := listen()
	go func() { for { c, e := l.Accept(); if e != nil { return }; go io.Copy(c, c) } }()
	for i := 0; i < hops; i++ { addr = plainRelay(addr, 64<<10) }
	c, _ := net.Dial("tcp", addr); defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok { tc.SetNoDelay(true) }
	msg := make([]byte, 1024); buf := make([]byte, 1024); var ds []float64
	for i := 0; i < n; i++ { t0 := time.Now(); c.Write(msg); io.ReadFull(c, buf); ds = append(ds, float64(time.Since(t0).Microseconds())/1000) }
	sort.Float64s(ds); return [2]float64{ds[len(ds)/2], ds[int(float64(len(ds))*0.95)]}
}
func main() {
	out := []Result{}
	payload := make([]byte, 32<<20); rand.Read(payload)
	trials := 5
	run := func(name, addr, mode string, hops, frame int, rate float64, window int, pl []byte) float64 {
		transfer(addr, pl[:1<<20], mode, hops, frame, rate, window) // warmup
		var ds []time.Duration
		for i := 0; i < trials; i++ { ds = append(ds, transfer(addr, pl, mode, hops, frame, rate, window)) }
		mbps := float64(len(pl)) * 8 / median(ds) / 1e6
		out = append(out, Result{Arm: name, Mbps: math.Round(mbps)})
		fmt.Printf("%-38s %8.0f Mb/s\n", name, mbps)
		return mbps
	}
	sinkAddr := sink(0, 0)
	direct := run("direct-plain", sinkAddr, "plain", 0, 256<<10, 0, 0, payload)
	// plain chains
	for _, hops := range []int{1, 2, 3} {
		addr := sinkAddr
		for i := 0; i < hops; i++ { addr = plainRelay(addr, 256<<10) }
		m := run(fmt.Sprintf("plain-%dhop-256K", hops), addr, "plain", 0, 256<<10, 0, 0, payload)
		out[len(out)-1].PctDirect = math.Round(m/direct*1000) / 10
	}
	// AEAD chains: build sink<-last(layer hops-1)<-...<-first(layer0)
	aeadChainTo := func(dst string, hops int) string {
		addr := dst
		for layer := hops - 1; layer >= 0; layer-- { addr = aeadRelay(addr, layer, layer == hops-1) }
		return addr
	}
	aeadChain := func(hops int) string { return aeadChainTo(sinkAddr, hops) }
	var aead3 float64
	for _, hops := range []int{1, 2, 3} {
		m := run(fmt.Sprintf("aead-%dhop-64K", hops), aeadChain(hops), "aead", hops, 64<<10, 0, 0, payload)
		out[len(out)-1].PctDirect = math.Round(m/direct*1000) / 10
		if hops == 3 { aead3 = m }
	}
	for _, fr := range []int{16 << 10, 256 << 10, 1 << 20} {
		m := run(fmt.Sprintf("aead-3hop-%dK", fr>>10), aeadChain(3), "aead", 3, fr, 0, 0, payload)
		out[len(out)-1].PctDirect = math.Round(m/direct*1000) / 10
	}
	// multipath: 4 parallel 8MiB aead-3hop
	{
		addr := aeadChain(3); var ds []time.Duration
		for t := 0; t < trials; t++ {
			t0 := time.Now(); var wg sync.WaitGroup
			for i := 0; i < 4; i++ { wg.Add(1); go func() { defer wg.Done(); transfer(addr, payload[:8<<20], "aead", 3, 64<<10, 0, 0) }() }
			wg.Wait(); ds = append(ds, time.Since(t0))
		}
		m := float64(len(payload)) * 8 / median(ds) / 1e6
		out = append(out, Result{"aead-3hop-multipath4x8MiB", math.Round(m), math.Round(m/direct*1000) / 10, "aggregate, 4 circuits"})
		fmt.Printf("%-38s %8.0f Mb/s\n", "aead-3hop-multipath4", m)
	}
	// WAN shaping: rate caps (userspace token bucket at sender, both arms)
	pl8 := payload[:8<<20]
	for _, rate := range []float64{100, 400, 1000} {
		d := run(fmt.Sprintf("shaped-direct-%gMbps", rate), sinkAddr, "plain", 0, 256<<10, rate, 0, pl8)
		m := run(fmt.Sprintf("shaped-aead3-%gMbps", rate), aeadChain(3), "aead", 3, 64<<10, rate, 0, pl8)
		out[len(out)-1].PctDirect = math.Round(m/d*1000) / 10
		out[len(out)-1].Note = "userspace rate cap both arms"
	}
	// WAN window/RTT emulation: ack every 256KiB delayed 25ms (~50ms RTT), in-flight window W
	ackSink := sink(256<<10, 25*time.Millisecond)
	// plain chain to ackSink
	plainToAck := ackSink; for i := 0; i < 3; i++ { plainToAck = plainRelay(plainToAck, 256<<10) }
	for _, w := range []int{256 << 10, 1 << 20, 4 << 20} {
		d := run(fmt.Sprintf("wan50ms-direct-win%dK", w>>10), ackSink, "plain", 0, 256<<10, 0, w, pl8)
		m := run(fmt.Sprintf("wan50ms-plain3-win%dK", w>>10), plainToAck, "plain", 0, 256<<10, 0, w, pl8)
		out[len(out)-1].PctDirect = math.Round(m/d*1000) / 10
		out[len(out)-1].Note = "ACK-delay window emulation, plain (AEAD ack path not framed)"
	}

	// WAN AEAD full seal+open nested, RTT window emulation (ack delay 25ms ~50ms RTT)
	for _, w := range []int{256 << 10, 1 << 20, 4 << 20} {
		d := run(fmt.Sprintf("wan50ms-direct-win%dK-b", w>>10), ackSink, "plain", 0, 256<<10, 0, w, pl8)
		for _, hops := range []int{1, 3} {
			m := run(fmt.Sprintf("wan50ms-aead%d-win%dK", hops, w>>10), aeadChainTo(ackSink, hops), "aead", hops, 64<<10, 0, w, pl8)
			out[len(out)-1].PctDirect = math.Round(m/d*1000) / 10
			out[len(out)-1].Note = "full nested AES-256-GCM seal+open; userspace ACK-delay RTT emulation"
		}
	}
	// Loss emulation: sink drops 10% of ACKs (deterministic), window 1MiB, ack delay 25ms.
	// TCP loss would stall window similarly; labelled emulation, not netem.
	lossSink := sinkLoss(256<<10, 25*time.Millisecond, 10)
	dl := run("wan50ms-loss10-direct-win1024K", lossSink, "plain", 0, 256<<10, 0, 1<<20, pl8)
	ml := run("wan50ms-loss10-aead3-win1024K", aeadChainTo(lossSink, 3), "aead", 3, 64<<10, 0, 1<<20, pl8)
	out[len(out)-1].PctDirect = math.Round(ml/dl*1000) / 10
	out[len(out)-1].Note = "10% ACK-drop emulation both arms"
	ml1 := run("wan50ms-loss10-aead1-win1024K", aeadChainTo(lossSink, 1), "aead", 1, 64<<10, 0, 1<<20, pl8)
	out[len(out)-1].PctDirect = math.Round(ml1/dl*1000) / 10
	// Rate+RTT combined: 100Mb/s cap + 50ms RTT window 1MiB (BDP=625KB)
	dr := run("wan100mbps50ms-direct", ackSink, "plain", 0, 256<<10, 100, 1<<20, pl8)
	mr := run("wan100mbps50ms-aead3", aeadChainTo(ackSink, 3), "aead", 3, 64<<10, 100, 1<<20, pl8)
	out[len(out)-1].PctDirect = math.Round(mr/dr*1000) / 10
	mr1 := run("wan100mbps50ms-aead1", aeadChainTo(ackSink, 1), "aead", 1, 64<<10, 100, 1<<20, pl8)
	out[len(out)-1].PctDirect = math.Round(mr1/dr*1000) / 10
	// Latency probe: 1KiB ping-pong plain direct vs 1/3 hop (loopback)
	for _, hops := range []int{0, 1, 3} {
		rtt := pingpong(hops, 2000)
		out = append(out, Result{fmt.Sprintf("rtt-loopback-%dhop", hops), 0, 0, fmt.Sprintf("p50=%.3fms p95=%.3fms 1KiB pingpong plain", rtt[0], rtt[1])})
		fmt.Printf("rtt %dhop p50=%.3fms p95=%.3fms\n", hops, rtt[0], rtt[1])
	}
	// compression / delta (effective goodput through aead3 cpu ceiling)
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog 0123456789. "), (32<<20)/57)
	for name, data := range map[string][]byte{"text-like": text, "random": payload} {
		var buf bytes.Buffer; w, _ := flate.NewWriter(&buf, 1); t0 := time.Now(); w.Write(data); w.Close(); enc := time.Since(t0)
		ratio := float64(buf.Len()) / float64(len(data))
		eff := aead3 / ratio
		out = append(out, Result{"compress-" + name, math.Round(eff), 0, fmt.Sprintf("ratio=%.3f enc=%.0fMb/s eff=aead3/ratio (upper, excl enc cpu in path)", ratio, float64(len(data))*8/enc.Seconds()/1e6)})
		fmt.Printf("compress %-10s ratio=%.3f enc=%.0f Mb/s eff<=%.0f\n", name, ratio, float64(len(data))*8/enc.Seconds()/1e6, eff)
	}
	// cache hit: local read+sha256 verify 1MiB object
	{
		obj := payload[:1<<20]; t0 := time.Now(); n := 200
		for i := 0; i < n; i++ { _ = sha256.Sum256(obj) }
		m := float64(n) * float64(len(obj)) * 8 / time.Since(t0).Seconds() / 1e6
		out = append(out, Result{"cache-hit-local-verify", math.Round(m), 0, "no network; hit-rate dependent, privacy: access pattern local only if prefetched in bulk"})
		fmt.Printf("cache-hit verify %.0f Mb/s\n", m)
	}
	// PIR control: 2-server XOR PIR, DB 1M x 32B, server scans whole DB
	{
		db := make([]byte, 1_000_000*32); rand.Read(db)
		idx := 424242; share := make([]byte, 1_000_000); rand.Read(share)
		t0 := time.Now(); reps := 5
		for r := 0; r < reps; r++ {
			var acc [32]byte
			for i := 0; i < 1_000_000; i++ {
				if share[i]&1 == 1 { for j := 0; j < 32; j++ { acc[j] ^= db[i*32+j] } }
			}
			_ = acc; _ = idx
		}
		per := time.Since(t0).Seconds() / float64(reps)
		out = append(out, Result{"pir-2srv-xor-control", 0, 0, fmt.Sprintf("DB=1Mx32B scan=%.1fms/query/server, query=1MB share, answer=32B; control plane only, not bulk", per*1000)})
		fmt.Printf("PIR control scan %.1f ms/query\n", per*1000)
	}
	// edge/anycast simulated: analytic latency only
	out = append(out, Result{"edge-anycast-sim", 0, 0, "simulated: RTT 50->10ms raises window cap 5x at fixed window (see wan50ms arms); no deployment, provider sees metadata"})
	b, _ := json.MarshalIndent(out, "", " ")
	os.WriteFile("results-go.json", b, 0644)
	fmt.Println(string(b))
}
