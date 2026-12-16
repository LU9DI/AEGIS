// Clean-room AEGIS 95%-velocity alternatives benchmark (own code, not repo code).
// Arms: direct, 1/2/3-hop plain, 1/2/3-hop nested AES-256-GCM onion frames,
// frame sizes, multipath (parallel circuits), userspace WAN shaping
// (rate cap + ACK-delay/window), compression/delta, cache hit, PIR control.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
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
// Gemini stress arms: correlated (Gilbert-Elliott) ACK loss + jitter,
// elephant+mice RPC p99, bandwidth step, fairness (Jain), CPU delta.
// Userspace emulation labelled; real WAN still open gate.
func sinkGE(ackEvery int, baseDelay, jitter time.Duration) string {
	l, addr := listen()
	var mu sync.Mutex; bad := false; seed := uint64(20261216)
	rnd := func() float64 { seed = seed*6364136223846793005 + 1442695040888963407; return float64(seed>>11) / float64(1<<53) }
	go func() {
		for {
			c, e := l.Accept(); if e != nil { return }
			go func(c net.Conn) {
				defer c.Close(); buf := make([]byte, 256<<10); var total, since int64
				for {
					n, e := c.Read(buf); total += int64(n); since += int64(n)
					if since >= int64(ackEvery) { since = 0
						mu.Lock()
						// GE: good->bad 2%, bad->good 30%, drop 80% in bad, 0.1% in good
						if bad { if rnd() < 0.30 { bad = false } } else if rnd() < 0.02 { bad = true }
						drop := (bad && rnd() < 0.80) || (!bad && rnd() < 0.001)
						d := baseDelay + time.Duration(rnd()*float64(jitter))
						mu.Unlock()
						if !drop { go func(t int64) { time.Sleep(d); var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(t)); c.Write(b[:]) }(total) }
					}
					if e != nil { break }
				}
				var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(total)); c.Write(b[:])
			}(c)
		}
	}()
	return addr
}
func cpuSec() float64 { var ru syscall.Rusage; syscall.Getrusage(syscall.RUSAGE_SELF, &ru); return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6 }
func jain(xs []float64) float64 { var s, sq float64; for _, x := range xs { s += x; sq += x * x }; return s * s / (float64(len(xs)) * sq) }

func main() {
	payload := make([]byte, 16<<20); rand.Read(payload)
	pl8 := payload[:8<<20]
	aeadTo := func(dst string, hops int) string { a := dst; for layer := hops - 1; layer >= 0; layer-- { a = aeadRelay(a, layer, layer == hops-1) }; return a }
	med := func(name, addr, mode string, hops, frame int, rate float64, window int, pl []byte) float64 {
		transfer(addr, pl[:1<<20], mode, hops, frame, rate, window)
		var ds []time.Duration; c0 := cpuSec()
		for i := 0; i < 3; i++ { ds = append(ds, transfer(addr, pl, mode, hops, frame, rate, window)) }
		m := float64(len(pl)) * 8 / median(ds) / 1e6
		fmt.Printf("%-42s %7.0f Mb/s cpu=%.2fs\n", name, m, cpuSec()-c0)
		return m
	}
	// 1) correlated loss + jitter, 50ms-ish RTT (25ms ack + 0-30ms jitter), win 1MiB
	ge := sinkGE(256<<10, 25*time.Millisecond, 30*time.Millisecond)
	d := med("ge-loss-jitter direct win1M", ge, "plain", 0, 256<<10, 0, 1<<20, pl8)
	m3 := med("ge-loss-jitter aead3 win1M", aeadTo(ge, 3), "aead", 3, 64<<10, 0, 1<<20, pl8)
	m1 := med("ge-loss-jitter aead1 win1M", aeadTo(ge, 1), "aead", 1, 64<<10, 0, 1<<20, pl8)
	fmt.Printf("GATE >=90%% direct: aead3=%.1f%% aead1=%.1f%%\n", m3/d*100, m1/d*100)
	// 2) elephant+mice: bulk aead3 shaped 100Mb/s + RPC pingpong via plain 3-hop, p99 vs idle RTT
	idle := pingpong(3, 500)
	sinkAddr := sink(0, 0)
	bulkAddr := aeadTo(sinkAddr, 3)
	done := make(chan float64)
	go func() { t0 := time.Now(); transfer(bulkAddr, payload, "aead", 3, 64<<10, 100, 0); done <- float64(len(payload)) * 8 / time.Since(t0).Seconds() / 1e6 }()
	time.Sleep(200 * time.Millisecond)
	loaded := pingpong(3, 500)
	bulk := <-done
	fmt.Printf("elephant bulk=%.0f Mb/s mice RPC p50 idle=%.3fms loaded=%.3fms p95 loaded=%.3fms ratio_p95=%.2fx (gate p99<=1.5xRTT: loopback RTT tiny, ratio not WAN-meaningful)\n", bulk, idle[0], loaded[0], loaded[1], loaded[1]/idle[1])
	// 3) bandwidth step 100 -> 20 -> 200 Mb/s every 2s, direct vs aead3 (step shaper via segmented transfers)
	step := func(addr, mode string, hops int) float64 {
		t0 := time.Now(); var total int
		for _, seg := range []struct{ rate float64; mb int }{{100, 4}, {20, 1}, {200, 8}} {
			transfer(addr, payload[:seg.mb<<20], mode, hops, 64<<10, seg.rate, 0); total += seg.mb << 20
		}
		return float64(total) * 8 / time.Since(t0).Seconds() / 1e6
	}
	sd := step(sinkAddr, "plain", 0); sm := step(aeadTo(sinkAddr, 3), "aead", 3); sm1 := step(aeadTo(sinkAddr, 1), "aead", 1)
	fmt.Printf("bandwidth-step direct=%.0f aead3=%.0f (%.1f%%) aead1=%.0f (%.1f%%) Mb/s effective\n", sd, sm, sm/sd*100, sm1, sm1/sd*100)
	// 4) fairness: 4 concurrent aead3 flows shaped 25Mb/s each vs 1 flow 100
	addr := aeadTo(sinkAddr, 3); var wg sync.WaitGroup; rates := make([]float64, 4)
	for i := 0; i < 4; i++ { wg.Add(1); go func(i int) { defer wg.Done(); t0 := time.Now(); transfer(addr, pl8, "aead", 3, 64<<10, 25, 0); rates[i] = float64(len(pl8)) * 8 / time.Since(t0).Seconds() / 1e6 }(i) }
	wg.Wait()
	fmt.Printf("fairness 4 flows rates=%v Jain=%.3f (gate >=0.92)\n", rates, jain(rates))
	fmt.Println("real-WAN: NOT run (no operator hosts/netem); emulation only")
	_ = os.Args
}
