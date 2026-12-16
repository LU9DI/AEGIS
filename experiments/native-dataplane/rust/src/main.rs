// Clean-room Rust data-plane prototype: nested AES-256-GCM frames, 1/3 hops,
// direct paired, optional sender rate cap (userspace shaping, both arms).
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn cipher(layer: u8) -> Aes256Gcm {
    let mut k = [0u8; 32]; for i in 0..32 { k[i] = layer.wrapping_mul(37).wrapping_add(i as u8); }
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k))
}
fn nonce(c: u64) -> [u8; 12] { let mut n = [0u8; 12]; n[4..].copy_from_slice(&c.to_be_bytes()); n }

fn sink() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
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

fn relay(next: String, layer: u8, last: bool) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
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
                    let pt = cip.decrypt(Nonce::from_slice(&nonce(ctr)), ct.as_slice()).unwrap(); ctr += 1;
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

fn transfer(addr: &str, payload: &[u8], hops: u8, frame: usize, rate_mbps: f64) -> f64 {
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
    let mut ack = [0u8; 8]; let _ = c.read_exact(&mut ack);
    t0.elapsed().as_secs_f64()
}
fn pace(t0: Instant, sent: u64, rate_mbps: f64) {
    let target = Duration::from_secs_f64(sent as f64 * 8.0 / (rate_mbps * 1e6));
    if let Some(d) = (t0 + target).checked_duration_since(Instant::now()) { thread::sleep(d); }
}

fn main() {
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
        let mut ds: Vec<f64> = (0..5).map(|_| transfer(&addr, pl, hops, frame, rate)).collect();
        ds.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("{name:26} {:8.0} Mb/s", pl.len() as f64 * 8.0 / ds[2] / 1e6);
    }
}
