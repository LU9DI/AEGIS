// Clean-room Rust data-plane prototype: nested AES-256-GCM frames, 1/3 hops,
// direct paired, optional sender rate cap (userspace shaping, both arms).
//
// wan-v1 pairable interface (arm B / D engine): with any --key=value args
// this binary emits ONE JSON row in the same shape as wan_harness.c /
// wan_arm_contract.py, so B can be paired by (cell_id, rep) against direct
// under EXTERNAL impairment (real netem or two-host WAN: --impair=off, the
// network does delay/loss/jitter). It cannot reproduce userspace
// Gilbert-Elliott/jitter impairment itself: requesting it exits 3 with a
// NOT_RUN JSON object instead of emitting unpaired numbers. TCP stream
// transfer does not measure per-frame rx latency, so lat_measured=false
// and Gate B must stay NOT_RUN for B until a datagram mode lands.
// Roles for the two-host operator campaign: --role=sink (receiver),
// --role=relay --next=HOST:PORT --layer=N --last=0|1 (one AEAD peel),
// default role=run (sender; local chain unless --peer=HOST:PORT given).
// No args = legacy loopback table, unchanged. 1-hop is not anonymous;
// PIR/Pirex stays control/discovery only (discovery-ms is wall time only).
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn cipher(layer: u8) -> Aes256Gcm {
    let mut k = [0u8; 32]; for i in 0..32 { k[i] = layer.wrapping_mul(37).wrapping_add(i as u8); }
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k))
}
fn nonce(c: u64) -> [u8; 12] { let mut n = [0u8; 12]; n[4..].copy_from_slice(&c.to_be_bytes()); n }

fn sink_at(bind: &str) -> String {
    let l = TcpListener::bind(bind).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || for c in l.incoming() {
        if let Ok(mut c) = c { thread::spawn(move || {
            let mut buf = vec![0u8; 262144]; let mut total: u64 = 0;
            loop { match c.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => total += n as u64 } }
            let _ = c.write_all(&total.to_be_bytes());
        }); }
    });
    addr
}
fn sink() -> String { sink_at("127.0.0.1:0") }

fn relay_at(bind: &str, next: String, layer: u8, last: bool) -> String {
    let l = TcpListener::bind(bind).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || for c in l.incoming() {
        if let Ok(c) = c {
            let next = next.clone();
            thread::spawn(move || {
                let mut c = c; let mut u = TcpStream::connect(&next).unwrap();
                let mut back_c = c.try_clone().unwrap(); let mut back_u = u.try_clone().unwrap();
                thread::spawn(move || { let _ = std::io::copy(&mut back_u, &mut back_c); });
                let cip = cipher(layer); let mut ctr: u64 = 0; let mut hdr = [0u8; 4];
                loop {
                    if c.read_exact(&mut hdr).is_err() { break; }
                    let n = u32::from_be_bytes(hdr) as usize;
                    let mut ct = vec![0u8; n];
                    if c.read_exact(&mut ct).is_err() { break; }
                    let pt = match cip.decrypt(Nonce::from_slice(&nonce(ctr)), ct.as_slice()) {
                        Ok(pt) => pt,
                        Err(_) => break, // tampered frame: drop, never forward
                    };
                    ctr += 1;
                    if last { if u.write_all(&pt).is_err() { break; } }
                    else {
                        if u.write_all(&(pt.len() as u32).to_be_bytes()).is_err() { break; }
                        if u.write_all(&pt).is_err() { break; }
                    }
                }
                let _ = u.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    addr
}
fn relay(next: String, layer: u8, last: bool) -> String {
    relay_at("127.0.0.1:0", next, layer, last)
}

fn transfer(addr: &str, payload: &[u8], hops: u8, frame: usize, rate_mbps: f64) -> (f64, u64) {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_nodelay(true).ok();
    let t0 = Instant::now(); let mut sent: u64 = 0;
    let cips: Vec<Aes256Gcm> = (0..hops).map(cipher).collect();
    let mut ctr = vec![0u64; hops as usize];
    for chunk in payload.chunks(frame) {
        if hops == 0 {
            sent += chunk.len() as u64;
            if rate_mbps > 0.0 { pace(t0, sent, rate_mbps); }
            c.write_all(chunk).unwrap();
        } else {
            let mut data = chunk.to_vec();
            for layer in (0..hops as usize).rev() {
                data = cips[layer].encrypt(Nonce::from_slice(&nonce(ctr[layer])), data.as_slice()).unwrap();
                ctr[layer] += 1;
            }
            sent += (data.len() + 4) as u64;
            if rate_mbps > 0.0 { pace(t0, sent, rate_mbps); }
            c.write_all(&(data.len() as u32).to_be_bytes()).unwrap();
            c.write_all(&data).unwrap();
        }
    }
    c.shutdown(std::net::Shutdown::Write).unwrap();
    let mut ack = [0u8; 8];
    let ack_total = match c.read_exact(&mut ack) {
        Ok(()) => u64::from_be_bytes(ack),
        Err(_) => 0,
    };
    (t0.elapsed().as_secs_f64(), ack_total)
}
fn pace(t0: Instant, sent: u64, rate_mbps: f64) {
    let target = Duration::from_secs_f64(sent as f64 * 8.0 / (rate_mbps * 1e6));
    if let Some(d) = (t0 + target).checked_duration_since(Instant::now()) { thread::sleep(d); }
}

fn parse_args() -> HashMap<String, String> {
    let mut m = HashMap::new();
    for a in std::env::args().skip(1) {
        if let Some(kv) = a.strip_prefix("--") {
            match kv.split_once('=') {
                Some((k, v)) => { m.insert(k.to_string(), v.to_string()); }
                None => { m.insert(kv.to_string(), "1".to_string()); }
            }
        }
    }
    m
}
fn get_f(m: &HashMap<String, String>, k: &str, d: f64) -> f64 {
    m.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(d)
}
fn get_u(m: &HashMap<String, String>, k: &str, d: u64) -> u64 {
    m.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(d)
}
fn get_s<'a>(m: &'a HashMap<String, String>, k: &str, d: &'a str) -> &'a str {
    m.get(k).map(|v| v.as_str()).unwrap_or(d)
}

fn selftest() {
    let cip = cipher(0);
    let ct = cip.encrypt(Nonce::from_slice(&nonce(7)), b"aegis-wan-v1".as_slice()).unwrap();
    let pt = cip.decrypt(Nonce::from_slice(&nonce(7)), ct.as_slice()).unwrap();
    assert_eq!(pt, b"aegis-wan-v1".to_vec());
    let mut bad = ct.clone();
    bad[0] ^= 1;
    let tamper_rejected = cip.decrypt(Nonce::from_slice(&nonce(7)), bad.as_slice()).is_err();
    println!("{{\"selftest\":\"{}\",\"tamper_rejected\":{},\"interface\":\"wan-v1\",\"arm\":\"B\"}}",
             if tamper_rejected { "PASS" } else { "FAIL" },
             if tamper_rejected { 1 } else { 0 });
    if !tamper_rejected { std::process::exit(1); }
}

fn run_wan_v1(m: &HashMap<String, String>) {
    if m.contains_key("selftest") { selftest(); return; }
    let role = get_s(m, "role", "run").to_string();
    if role == "sink" || role == "relay" {
        let bind = get_s(m, "bind", "127.0.0.1:0").to_string();
        let addr = if role == "sink" {
            sink_at(&bind)
        } else {
            relay_at(&bind, get_s(m, "next", "").to_string(),
                     get_u(m, "layer", 0) as u8, get_u(m, "last", 0) == 1)
        };
        println!("{{\"role\":\"{}\",\"addr\":\"{}\",\"interface\":\"wan-v1\"}}", role, addr);
        std::io::stdout().flush().ok();
        loop { thread::sleep(Duration::from_secs(3600)); }
    }
    let impair = get_s(m, "impair", "off").to_string();
    let loss = get_f(m, "loss-pct", 0.0);
    let jit = get_f(m, "jitter-fwd-ms", 0.0) + get_f(m, "jitter-rev-ms", 0.0);
    let ge = get_s(m, "loss-model", "") == "ge";
    if impair != "off" && (loss > 0.0 || jit > 0.0 || ge) {
        println!("{{\"status\":\"NOT_RUN\",\"arm\":\"B\",\"interface\":\"wan-v1\",\
                  \"reason\":\"Rust arm has no userspace GE/jitter impairment; \
                  pair it under external netem/WAN with --impair=off\"}}");
        std::process::exit(3);
    }
    let hops = get_u(m, "hops", 3) as u8;
    let nbytes = get_u(m, "bytes", 8 << 20) as usize;
    let frame = get_u(m, "frame", 65536) as usize;
    let rate = get_f(m, "rate-mbps", 0.0);
    let discovery_ms = get_f(m, "discovery-ms", 0.0);
    let cache = get_s(m, "cache", if hops == 0 { "none" } else { "miss" }).to_string();
    let payload = vec![0xA5u8; nbytes];
    let t0 = Instant::now();
    if discovery_ms > 0.0 { thread::sleep(Duration::from_secs_f64(discovery_ms / 1000.0)); }
    let (secs, verify_fail, wire): (f64, u64, u64) = if cache == "hit" {
        // Local encrypted-cache serve: seal+open locally, zero bulk on wire.
        let cip = cipher(0);
        let mut ctr: u64 = 0; let mut ok: u64 = 0;
        for chunk in payload.chunks(frame) {
            let ct = cip.encrypt(Nonce::from_slice(&nonce(ctr)), chunk).unwrap();
            match cip.decrypt(Nonce::from_slice(&nonce(ctr)), ct.as_slice()) {
                Ok(pt) if pt.len() == chunk.len() => ok += pt.len() as u64,
                _ => {}
            }
            ctr += 1;
        }
        (t0.elapsed().as_secs_f64(), if ok == nbytes as u64 { 0 } else { 1 }, 0)
    } else {
        let peer = get_s(m, "peer", "").to_string();
        let addr = if !peer.is_empty() {
            peer
        } else {
            let s = sink();
            let mut a = s;
            for layer in (0..hops).rev() { a = relay(a, layer, layer == hops - 1); }
            a
        };
        let (xfer_secs, ack_total) = transfer(&addr, &payload, hops, frame, rate);
        let frames = (nbytes as u64 + frame as u64 - 1) / frame as u64;
        let wire = if hops == 0 { nbytes as u64 }
                   else { nbytes as u64 + frames * (4 + 16 * hops as u64) };
        (discovery_ms / 1000.0 + xfer_secs,
         if ack_total == nbytes as u64 { 0 } else { 1 }, wire)
    };
    let goodput = nbytes as f64 * 8.0 / secs / 1e6;
    println!("{{\"interface\":\"wan-v1\",\"arm\":\"{}\",\"cell_id\":\"{}\",\"rep\":{},\
              \"rate_mbps\":{},\"rtt_ms\":{},\"ge_mean_loss_pct\":{},\"hops\":{},\
              \"bytes\":{},\"goodput_mbps\":{:.3},\"lat_rx_p50_ms\":0.0,\
              \"lat_rx_p95_ms\":0.0,\"lat_measured\":false,\"verify_fail\":{},\
              \"cache\":\"{}\",\"wire_bulk_bytes\":{},\"discovery_ms\":{},\
              \"impair\":\"{}\"}}",
             get_s(m, "arm", "B"), get_s(m, "cell-id", "local"), get_u(m, "rep", 0),
             rate, get_f(m, "rtt-ms", 0.0), get_f(m, "ge-mean-loss-pct", 0.0),
             hops, nbytes, goodput, verify_fail, cache, wire, discovery_ms, impair);
    if verify_fail > 0 { std::process::exit(1); }
}

fn main() {
    let args = parse_args();
    if !args.is_empty() { run_wan_v1(&args); return; }
    let payload = vec![0xA5u8; 32 << 20];
    let s = sink();
    let chain = |hops: u8| { let mut a = s.clone(); for layer in (0..hops).rev() { a = relay(a, layer, layer == hops - 1); } a };
    for (name, addr, hops, frame, rate, pl) in [
        ("rust-direct", s.clone(), 0u8, 262144usize, 0.0f64, &payload[..]),
        ("rust-aead1-64K", chain(1), 1, 65536, 0.0, &payload[..]),
        ("rust-aead3-64K", chain(3), 3, 65536, 0.0, &payload[..]),
        ("rust-aead3-256K", chain(3), 3, 262144, 0.0, &payload[..]),
        ("rust-shaped100-direct", s.clone(), 0, 262144, 100.0, &payload[..8 << 20]),
        ("rust-shaped100-aead3", chain(3), 3, 65536, 100.0, &payload[..8 << 20]),
        ("rust-shaped100-aead1", chain(1), 1, 65536, 100.0, &payload[..8 << 20]),
    ] {
        transfer(&addr, &pl[..1 << 20], hops, frame, rate);
        let mut ds: Vec<f64> = (0..5).map(|_| transfer(&addr, pl, hops, frame, rate).0).collect();
        ds.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("{name:26} {:8.0} Mb/s", pl.len() as f64 * 8.0 / ds[2] / 1e6);
    }
}
