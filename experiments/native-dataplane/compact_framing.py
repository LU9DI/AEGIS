#!/usr/bin/env python3
"""Compact 1-hop bulk framing: lower the PMTU break-even from #197.

Redesigned path (NOT 3-hop): PIR = control/discovery only; bulk = 1 hop
AEAD (not anonymous vs the relay); native cache hit reported separate.
#197 (middlebox_pmtu_probe) modelled wire overhead 108 B/frame
(IPv6+UDP 48, explicit AEAD nonce 12 + tag 16, AEGIS hdr 16, relay hdr
16) vs a PMTU-aware direct denominator at 40 B: payload-efficiency
ratio >= 0.95 only from PMTU 1400; at 1280 overhead alone fails Gate A.
Its "compact 76 B" variant was a parameter, not an implementation.

This slice implements that variant, one step further, as a real codec:

  header 8 B: flags/version 1 | key_epoch 1 | seq uint32 4 | stream 2
  nonce: implicit -- epoch_salt (12 B, from handshake) XOR seq in the
         low 32 bits; never transmitted (-12 B)
  conn/relay routing: implicit in the UDP 4-tuple / relay mapping state
         of the 1-hop bulk path; no relay header (-16 B), AEGIS hdr
         16 -> 8 (-8 B)
  AEAD: ChaCha20-Poly1305 (RFC 8439), full 16 B tag, header as AAD.
        Pure-Python reference here (stdlib only, zero deps); the native
        arm must use a reviewed library -- this proves framing/overhead
        and gate arithmetic, not production crypto performance.
  wire overhead: 48 + 8 + 16 = 72 B/frame.

Safety invariants (fail closed):
  - seq is per (key, epoch); sender refuses seq wrap -- rekey (new
    epoch) is mandatory before 2**32 frames, nonce reuse impossible
    by construction within an epoch.
  - receiver: sliding replay window (1024) per epoch; replayed, stale
    (below window), wrong-epoch, truncated or tampered frames are
    rejected, never partially delivered.
  - epoch change resets replay state only via explicit rekey call.

Pre-registered gate (paired vs direct, same PMTU, direct overhead
40 B as in #197; payload sized to PMTU):
  ratio >= 0.95 at PMTU 760, 1280 and 1400; break-even PMTU <= 760;
  tamper rejection 100%; replay rejection 100%.
Measured from actual encoded frame lengths, not parameters.
NOT WAN, NOT netem, no 95%-of-surface claim, no ZK claim. The two-host
operator campaign (#196, Lucas hosts/cost decision) must still measure
real wire bytes; Python encode throughput is reported for honesty and
is NOT a gate (native arm owns throughput).
"""
import argparse, hashlib, hmac, json, struct, sys, time

IP_UDP = 48
HEADER_LEN = 8
TAG_LEN = 16
OVERHEAD_COMPACT = IP_UDP + HEADER_LEN + TAG_LEN      # 72
OVERHEAD_LEGACY = 108                                  # #197 parameter
OVERHEAD_DIRECT = 40                                   # #197 denominator
VERSION = 1
REPLAY_WINDOW = 1024
SEQ_MAX = 2**32 - 1


# --- ChaCha20-Poly1305 AEAD, RFC 8439 (reference implementation) ---
def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = _rotl(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = _rotl(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = _rotl(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = _rotl(s[b], 7)


def _chacha_block(key, counter, nonce):
    const = b"expand 32-byte k"
    st = list(struct.unpack("<4I", const) + struct.unpack("<8I", key)
              + (counter,) + struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[((a + b) & 0xFFFFFFFF)
                                 for a, b in zip(w, st)])


def _chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter, nonce)
        counter += 1
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def _poly1305(msg, key32):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(blk, "little")
                + (1 << (8 * len(blk)))) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(b):
    return b"" if len(b) % 16 == 0 else b"\x00" * (16 - len(b) % 16)


def aead_encrypt(key, nonce, plaintext, aad):
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha_xor(key, 1, nonce, plaintext)
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + struct.pack("<QQ", len(aad), len(ct)))
    return ct + _poly1305(mac_data, otk)


def aead_decrypt(key, nonce, ct_tag, aad):
    if len(ct_tag) < TAG_LEN:
        raise ValueError("truncated")
    ct, tag = ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:]
    otk = _chacha_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + struct.pack("<QQ", len(aad), len(ct)))
    if not hmac.compare_digest(_poly1305(mac_data, otk), tag):
        raise ValueError("aead tag mismatch")
    return _chacha_xor(key, 1, nonce, ct)


# --- Compact framing codec ---
class CompactSender:
    def __init__(self, key, epoch_salt, epoch=0):
        assert len(key) == 32 and len(epoch_salt) == 12
        self.key, self.salt, self.epoch, self.seq = key, epoch_salt, epoch, 0

    def rekey(self, key, epoch_salt):
        self.key, self.salt = key, epoch_salt
        self.epoch = (self.epoch + 1) % 256
        self.seq = 0

    def _nonce(self, seq):
        low = int.from_bytes(self.salt[8:], "little") ^ seq
        return self.salt[:8] + low.to_bytes(4, "little")

    def encode(self, payload, stream_id=0, flags=0):
        if self.seq > SEQ_MAX:
            raise OverflowError("seq exhausted: rekey required")
        hdr = struct.pack(">BBIH", (VERSION << 4) | (flags & 0x0F),
                          self.epoch, self.seq, stream_id)
        frame = hdr + aead_encrypt(self.key, self._nonce(self.seq),
                                   payload, hdr)
        self.seq += 1
        return frame


class CompactReceiver:
    def __init__(self, key, epoch_salt, epoch=0):
        assert len(key) == 32 and len(epoch_salt) == 12
        self.key, self.salt, self.epoch = key, epoch_salt, epoch
        self.top = -1
        self.seen = 0  # bitmap of REPLAY_WINDOW seqs ending at top

    def rekey(self, key, epoch_salt):
        self.key, self.salt = key, epoch_salt
        self.epoch = (self.epoch + 1) % 256
        self.top, self.seen = -1, 0

    def _nonce(self, seq):
        low = int.from_bytes(self.salt[8:], "little") ^ seq
        return self.salt[:8] + low.to_bytes(4, "little")

    def decode(self, frame):
        if len(frame) < HEADER_LEN + TAG_LEN:
            raise ValueError("truncated frame")
        hdr, body = frame[:HEADER_LEN], frame[HEADER_LEN:]
        ver_flags, epoch, seq, stream_id = struct.unpack(">BBIH", hdr)
        if ver_flags >> 4 != VERSION:
            raise ValueError("bad version")
        if epoch != self.epoch:
            raise ValueError("wrong epoch")
        if seq <= self.top - REPLAY_WINDOW:
            raise ValueError("stale seq below replay window")
        if seq <= self.top and (self.seen >> (self.top - seq)) & 1:
            raise ValueError("replay")
        pt = aead_decrypt(self.key, self._nonce(seq), body, hdr)
        # commit replay state only after AEAD verification succeeds
        if seq > self.top:
            shift = seq - self.top
            self.seen = ((self.seen << shift) | 1) if shift < REPLAY_WINDOW else 1
            self.seen &= (1 << REPLAY_WINDOW) - 1
            self.top = seq
        else:
            self.seen |= 1 << (self.top - seq)
        return stream_id, pt


# --- Gate arithmetic from measured frame lengths ---
def ratio_vs_direct(pmtu, overhead, direct=OVERHEAD_DIRECT):
    return (pmtu - overhead) / (pmtu - direct)


def breakeven_pmtu(overhead, direct=OVERHEAD_DIRECT, gate=0.95):
    return (overhead - gate * direct) / (1.0 - gate)


def run():
    key = hashlib.sha256(b"aegis-compact-framing-test-key").digest()
    salt = hashlib.sha256(b"epoch-salt").digest()[:12]
    out = {"model": "codec+measured frame lengths, NOT WAN/netem",
           "overhead_compact": OVERHEAD_COMPACT,
           "overhead_legacy_197": OVERHEAD_LEGACY,
           "overhead_direct": OVERHEAD_DIRECT,
           "breakeven_compact": round(breakeven_pmtu(OVERHEAD_COMPACT), 1),
           "breakeven_legacy": round(breakeven_pmtu(OVERHEAD_LEGACY), 1),
           "by_pmtu": {}}
    for pmtu in (576, 760, 1200, 1280, 1400, 1500):
        payload = bytes(pmtu - OVERHEAD_COMPACT)
        s = CompactSender(key, salt)
        frame = s.encode(payload, stream_id=7)
        wire = len(frame) + IP_UDP
        assert wire == pmtu, (wire, pmtu)  # payload sized to PMTU exactly
        r = CompactReceiver(key, salt)
        sid, pt = r.decode(frame)
        assert sid == 7 and pt == payload
        out["by_pmtu"][pmtu] = {
            "payload_bytes": len(payload), "wire_bytes": wire,
            "ratio_compact": round(ratio_vs_direct(pmtu, OVERHEAD_COMPACT), 4),
            "ratio_legacy_108": round(ratio_vs_direct(pmtu, OVERHEAD_LEGACY), 4),
            "gate95_compact": ratio_vs_direct(pmtu, OVERHEAD_COMPACT) >= 0.95}
    # tamper: every single-bit flip class must reject
    s = CompactSender(key, salt)
    frame = bytearray(s.encode(b"x" * 512, stream_id=1))
    rejected = trials = 0
    for pos in range(0, len(frame), 7):
        bad = bytearray(frame); bad[pos] ^= 1
        trials += 1
        try:
            CompactReceiver(key, salt).decode(bytes(bad))
        except ValueError:
            rejected += 1
    out["tamper"] = {"trials": trials, "rejected": rejected}
    # replay: second delivery of a valid frame must reject
    r = CompactReceiver(key, salt)
    r.decode(bytes(frame))
    try:
        r.decode(bytes(frame)); out["replay_rejected"] = False
    except ValueError:
        out["replay_rejected"] = True
    # honest Python throughput (not a gate; native arm owns throughput)
    s = CompactSender(key, salt)
    payload = bytes(1208)
    t0 = time.perf_counter()
    for _ in range(200):
        s.encode(payload)
    dt = time.perf_counter() - t0
    out["python_encode_mbps_ref_only"] = round(200 * len(payload) * 8 / dt / 1e6, 1)
    out["gate"] = ("PASS" if all(out["by_pmtu"][p]["gate95_compact"]
                                 for p in (760, 1280, 1400))
                   and out["breakeven_compact"] <= 760
                   and rejected == trials and out["replay_rejected"]
                   else "FAIL")
    out["non_claims"] = ["not WAN", "not 95% of surface proven",
                         "1-hop not anonymous vs relay",
                         "PIR control-only", "no ZK",
                         "pure-Python AEAD is reference, not production"]
    out["cache_hit"] = {"wire_bulk_bytes": 0, "reported": "SEPARATE"}
    return out


def selftest():
    # RFC 8439 section A.5 AEAD test vector
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f"
                        "909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer "
          b"you only one tip for the future, sunscreen would be it.")
    ct_tag = aead_encrypt(key, nonce, pt, aad)
    assert ct_tag[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", ct_tag[-16:].hex()
    assert aead_decrypt(key, nonce, ct_tag, aad) == pt
    r = run()
    assert r["gate"] == "PASS", r
    assert r["by_pmtu"][760]["ratio_compact"] >= 0.95
    assert r["by_pmtu"][1280]["ratio_legacy_108"] < 0.95  # #197 baseline
    print("selftest PASS")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    print(json.dumps(run(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
