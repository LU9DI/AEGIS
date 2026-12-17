/* AEGIS WAN harness (experiment, clean-room, synthetic payloads only).
 *
 * Real datagram sockets through a userspace impairment proxy. Default
 * transport is AF_UNIX datagrams (this sandbox blocks IP UDP sendto
 * with EPERM and has no sch_netem); --transport=udp uses IP UDP
 * loopback for operator hosts. Unix datagrams preserve packet, loss,
 * delay and rate semantics but exclude the IP stack/NIC.
 * per-direction delay (RTT/2) + optional asymmetric uniform jitter
 * (--jitter-fwd-ms/--jitter-rev-ms), seeded Bernoulli or Gilbert-Elliott
 * burst loss (--loss-model=ge --ge-p/--ge-r/--ge-loss-good/--ge-loss-bad,
 * fractions; stationary mean reported), token-bucket rate
 * cap and a bounded queue with tail drop. This is LABELLED USERSPACE
 * EMULATION, not netem and not WAN. For real netem on an operator host
 * see netem_operator.sh (runs this binary with --impair=off inside a
 * netns where tc netem/tbf shape lo).
 * Split roles for two-netns/veth netem (netem_veth_pair.sh, GitHub
 * Actions ubuntu-latest): --role=rx --bind-ip=A --port=N in the rx
 * netns, --role=tx --peer-ip=A --peer-port=N in the tx netns, both
 * --impair=off --transport=udp; tc netem/tbf on each veth egress is
 * the only impairment. Split mode derives the bench AEAD key from
 * --seed (both sides must match; bench-only, never production).
 * AF_UNIX split (--bind-path/--peer-path) exists so the tx/rx logic
 * is testable where IP UDP is blocked; it is not netem evidence.
 *
 * Arms: hops=0 direct (plain, paired denominator), hops=1 config C
 * (1-hop bulk), hops=3 config B (nested AES-256-GCM, full tag verify
 * on open at the receiver for every layer of every arrival).
 * Modes: baseline (burst window, RTO-only retransmit), recovery
 * (pacing at link rate + SACK fast retransmit + shorter RTO),
 * multipath (2 paths at rate/2 each, independent loss seeds,
 * retransmit on the other path; total shaped bandwidth unchanged).
 *
 * Window = BDP (rate x RTT), clamped. AEAD keys are random per run;
 * nonces derive from (layer, seq) and sealed frames are cached for
 * retransmission, so a nonce is never reused with different plaintext
 * in a run. Bench-only construction, never production crypto.
 * Header timestamps are unauthenticated (latency sampling only);
 * seq/total/len/hops are AEAD AAD.
 *
 * Build: cc -O2 -o wan_harness wan_harness.c -lcrypto -lpthread
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static double now_s(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}
static double rng_unit(uint64_t *s) { /* xorshift64* */
    uint64_t x = *s; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; *s = x;
    return ((x * 0x2545F4914F6CDD1DULL) >> 11) * (1.0 / 9007199254740992.0);
}

typedef struct {
    double rate_mbps, rtt_ms, loss_pct;
    int hops, mode; /* 0 baseline 1 recovery 2 multipath */
    int ack_hop; /* 0 end-to-end ACK (default) 1 hop-local ACK via relays */
    int ack_auth; /* 0 legacy ACK1 (default) 1 ACK2 HMAC-SHA256-128, fail-closed */
    int loss_model; /* 0 Bernoulli 1 Gilbert-Elliott burst */
    double ge_p, ge_r, ge_loss_good, ge_loss_bad; /* GE transition/loss fractions */
    double jitter_fwd_ms, jitter_rev_ms; /* asymmetric uniform +/- jitter */
    double discovery_ms; /* simulated PIR control/discovery phase, in wall */
    int cache_hit; /* 1: serve locally after discovery, no bulk on wire */
    long bytes; int frame; uint64_t seed; int impair; int transport; /*0 unix 1 udp*/
    int role; /*0 combined 1 tx 2 rx*/ int port, peer_port;
    char bind_ip[64], peer_ip[64], bind_path[108], peer_path[108];
} Cfg;
static Cfg cfg;
static unsigned char key[32];
static unsigned char ack_key[32]; /* SHA256(domain||key); bench-only */
static long ack_auth_fail; /* sender-side rejected ACK2/legacy-downgrade count */
#define HDR 24
#define MAXPKT 65536

/* ---- AEAD nested seal/open ---- */
static int aead(int enc, int layer, uint32_t seq, const unsigned char *aad, int aadlen,
                const unsigned char *in, int inlen, unsigned char *out) {
    unsigned char nonce[12] = {0};
    nonce[0] = (unsigned char)layer;
    memcpy(nonce + 4, &seq, 4);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = 0, l = 0;
    if (!c) return -1;
    if (enc) {
        if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) != 1) goto done;
        if (EVP_EncryptUpdate(c, NULL, &l, aad, aadlen) != 1) goto done;
        if (EVP_EncryptUpdate(c, out, &l, in, inlen) != 1) goto done;
        if (EVP_EncryptFinal_ex(c, out + inlen, &l) != 1) goto done;
        if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + inlen) != 1) goto done;
        ok = inlen + 16;
    } else {
        if (inlen < 16) goto done;
        if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) != 1) goto done;
        if (EVP_DecryptUpdate(c, NULL, &l, aad, aadlen) != 1) goto done;
        if (EVP_DecryptUpdate(c, out, &l, in, inlen - 16) != 1) goto done;
        if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + inlen - 16)) != 1) goto done;
        if (EVP_DecryptFinal_ex(c, out + inlen - 16, &l) != 1) goto done; /* tag verify */
        ok = inlen - 16;
    }
done:
    EVP_CIPHER_CTX_free(c);
    return ok ? ok : -1;
}
static void make_aad(unsigned char aad[16], uint32_t seq, uint32_t total, uint32_t plen, int hops) {
    memcpy(aad, &seq, 4); memcpy(aad + 4, &total, 4); memcpy(aad + 8, &plen, 4);
    uint32_t h = (uint32_t)hops; memcpy(aad + 12, &h, 4);
}

/* ---- ACK wire format ----
 * Legacy ACK1 (136 B): magic + cum + 1024-bit SACK bitmap, unauthenticated
 * plaintext -- a spoofed ACK can falsely advance the window / suppress
 * retransmission (docs/ACK-HOP-PRIVACY-95.md residual). Opt-in
 * --ack-auth=hmac: ACK2 (152 B) = ACK1 body with ACK2 magic + 16 B
 * truncated HMAC-SHA256(ack_key, body). Verification is fail-closed:
 * when ack_auth is on, legacy ACK1 (downgrade) and bad-tag ACK2 are
 * rejected and counted, never applied. ack_key derives from the bench
 * AEAD key (random combined / seed-derived split, so both split sides
 * agree without new flags); one key per run, NOT per-link -- production
 * per-link keys from the handshake remain an open gate, not claimed.
 * Replay of a genuine old ACK is idempotent here (acked[] only grows,
 * cum/SACK describe frames the peer really had). FIN1 stays
 * unauthenticated: it only ends post-complete rx grace, never sets
 * complete. Default stays ACK1 so netem campaign evidence is unchanged. */
#define ACK_BODY 136
#define ACK2_LEN 152
static void derive_ack_key(void) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); unsigned int l = 0;
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    EVP_DigestUpdate(c, "aegis-ack2-v1", 13);
    EVP_DigestUpdate(c, key, 32);
    EVP_DigestFinal_ex(c, ack_key, &l);
    EVP_MD_CTX_free(c);
}
static int build_ack(const unsigned char *seen, int total, unsigned char ack[ACK2_LEN]) {
    uint32_t cum = 0; while (cum < (uint32_t)total && seen[cum]) cum++;
    memcpy(ack, cfg.ack_auth ? "ACK2" : "ACK1", 4); memcpy(ack + 4, &cum, 4);
    memset(ack + 8, 0, 128);
    for (int i = 0; i < 1024 && cum + i < (uint32_t)total; i++)
        if (seen[cum + i]) ack[8 + i / 8] |= (1 << (i % 8));
    if (!cfg.ack_auth) return ACK_BODY;
    unsigned char mac[32]; unsigned int ml = 0;
    HMAC(EVP_sha256(), ack_key, 32, ack, ACK_BODY, mac, &ml);
    memcpy(ack + ACK_BODY, mac, 16);
    return ACK2_LEN;
}
/* 1 = valid (cum/bitmap set), 0 = not an ACK for this mode, -1 = auth fail */
static int parse_ack(const unsigned char *ack, int n, uint32_t *cum) {
    if (cfg.ack_auth) {
        if (n >= 4 && !memcmp(ack, "ACK1", 4)) return -1; /* downgrade */
        if (n < ACK2_LEN || memcmp(ack, "ACK2", 4)) return 0;
        unsigned char mac[32]; unsigned int ml = 0;
        HMAC(EVP_sha256(), ack_key, 32, ack, ACK_BODY, mac, &ml);
        if (CRYPTO_memcmp(mac, ack + ACK_BODY, 16)) return -1;
    } else if (n < ACK_BODY || memcmp(ack, "ACK1", 4)) return 0;
    memcpy(cum, ack + 4, 4);
    return 1;
}

/* ---- impairment proxy (one per path) ---- */
typedef struct { struct sockaddr_storage ss; socklen_t len; } Addr;
typedef struct QItem { double release; int len; int is_ack; Addr dst; unsigned char buf[MAXPKT]; struct QItem *next; } QItem;
typedef struct {
    int in_sock, out_sock; Addr recv_addr, sender_addr; int have_sender;
    double rate_Bps, delay_s, loss; uint64_t rng_fwd, rng_rev;
    uint64_t rng_jit_fwd, rng_jit_rev; int ge_bad_fwd, ge_bad_rev;
    long ge_bad_fwd_pkts, ge_bad_rev_pkts;
    double next_token; long queue_bytes, queue_cap;
    long fwd_in, fwd_drop_loss, fwd_drop_tail, rev_in, rev_drop_loss;
    volatile int stop;
} Proxy;

static int drop_packet(uint64_t *rng, int *ge_bad, long *ge_bad_pkts, double bern_loss) {
    if (cfg.loss_model == 1) {
        if (*ge_bad) { (*ge_bad_pkts)++; if (rng_unit(rng) < cfg.ge_r) *ge_bad = 0; }
        else if (rng_unit(rng) < cfg.ge_p) *ge_bad = 1;
        return rng_unit(rng) < (*ge_bad ? cfg.ge_loss_bad : cfg.ge_loss_good);
    }
    return rng_unit(rng) < bern_loss;
}
static double jitter_s(uint64_t *rng, double jitter_ms) {
    return jitter_ms > 0 ? (rng_unit(rng) * 2.0 - 1.0) * jitter_ms / 1000.0 : 0;
}
static void *proxy_thread(void *arg) {
    Proxy *p = arg;
    QItem *head = NULL, *tail = NULL;
    unsigned char buf[MAXPKT];
    while (!p->stop) {
        struct pollfd pf[2] = {{p->in_sock, POLLIN, 0}, {p->out_sock, POLLIN, 0}};
        int timeout_ms = head ? 1 : 5;
        if (poll(pf, 2, timeout_ms) > 0) {
            if (pf[0].revents & POLLIN) { /* sender -> receiver (data) */
                Addr src; src.len = sizeof src.ss;
                int n = recvfrom(p->in_sock, buf, sizeof buf, 0, (struct sockaddr *)&src.ss, &src.len);
                if (n > 0) {
                    p->sender_addr = src; p->have_sender = 1; p->fwd_in++;
                    if (cfg.impair && drop_packet(&p->rng_fwd, &p->ge_bad_fwd, &p->ge_bad_fwd_pkts, p->loss)) { p->fwd_drop_loss++; }
                    else if (cfg.impair && p->queue_bytes + n > p->queue_cap) { p->fwd_drop_tail++; }
                    else {
                        QItem *q = malloc(sizeof(QItem));
                        double t = now_s();
                        double rel = t + (cfg.impair ? p->delay_s + jitter_s(&p->rng_jit_fwd, cfg.jitter_fwd_ms) : 0);
                        if (rel < t) rel = t;
                        if (cfg.impair && p->rate_Bps > 0) {
                            if (p->next_token < t) p->next_token = t;
                            if (rel < p->next_token) rel = p->next_token;
                            p->next_token = rel + n / p->rate_Bps;
                        }
                        q->release = rel; q->len = n; q->is_ack = 0; q->dst = p->recv_addr; q->next = NULL;
                        memcpy(q->buf, buf, n);
                        if (tail) tail->next = q; else head = q;
                        tail = q; p->queue_bytes += n;
                    }
                }
            }
            if (pf[1].revents & POLLIN) { /* receiver -> sender (ACK) */
                int n = recv(p->out_sock, buf, sizeof buf, 0);
                if (n > 0 && p->have_sender) {
                    p->rev_in++;
                    if (cfg.impair && drop_packet(&p->rng_rev, &p->ge_bad_rev, &p->ge_bad_rev_pkts, p->loss)) { p->rev_drop_loss++; }
                    else {
                        QItem *q = malloc(sizeof(QItem));
                        { double tnow = now_s();
                          q->release = tnow + (cfg.impair ? p->delay_s + jitter_s(&p->rng_jit_rev, cfg.jitter_rev_ms) : 0);
                          if (q->release < tnow) q->release = tnow; }
                        q->len = n; q->is_ack = 1; q->dst = p->sender_addr; q->next = NULL;
                        memcpy(q->buf, buf, n);
                        /* insert sorted by release (ACKs may precede queued data) */
                        if (!head || q->release < head->release) { q->next = head; head = q; if (!tail) tail = q; }
                        else { QItem *c = head; while (c->next && c->next->release <= q->release) c = c->next;
                               q->next = c->next; c->next = q; if (!q->next) tail = q; }
                        p->queue_bytes += n;
                    }
                }
            }
        }
        double t = now_s();
        while (head && head->release <= t) {
            QItem *q = head; head = q->next; if (!head) tail = NULL;
            p->queue_bytes -= q->len;
            if (sendto(q->is_ack ? p->in_sock : p->out_sock, q->buf, q->len, MSG_DONTWAIT,
                   (struct sockaddr *)&q->dst.ss, q->dst.len) < 0 && errno == EAGAIN) {
                q->release = now_s() + 0.001; q->next = head; head = q;
                if (!tail) tail = q;
                p->queue_bytes += q->len;
                break;
            }
            free(q);
        }
    }
    while (head) { QItem *q = head; head = q->next; free(q); }
    return NULL;
}

/* ---- receiver ---- */
typedef struct {
    int sock, total, hops; unsigned char *seen; long received, dup, verify_fail, bytes_ok;
    double *rx_lat; int n_rx_lat;
    volatile int stop, fin; /* fin: tx confirmed acked==total (teardown) */
} Receiver;
static void *receiver_thread(void *arg) {
    Receiver *r = arg;
    unsigned char buf[MAXPKT], tmp1[MAXPKT], tmp2[MAXPKT];
    while (!r->stop) {
        struct pollfd pf = {r->sock, POLLIN, 0};
        if (poll(&pf, 1, 5) <= 0) continue;
        Addr src; src.len = sizeof src.ss;
        int n = recvfrom(r->sock, buf, sizeof buf, 0, (struct sockaddr *)&src.ss, &src.len);
        if (n >= 8 && !memcmp(buf, "FIN1", 4)) { /* tx teardown: only
            honoured once rx already has every frame (fail-closed: FIN
            never sets complete, it only ends the post-complete grace) */
            uint32_t ft; memcpy(&ft, buf + 4, 4);
            if ((int)ft == r->total && r->received == r->total) r->fin = 1;
            continue;
        }
        if (n < HDR) continue;
        uint32_t seq, total, plen; memcpy(&seq, buf + 4, 4); memcpy(&total, buf + 8, 4); memcpy(&plen, buf + 12, 4);
        if ((int)seq >= r->total) continue;
        int clen = n - HDR, ok = 1;
        if (r->hops > 0) {
            unsigned char aad[16]; make_aad(aad, seq, total, plen, r->hops);
            const unsigned char *cur = buf + HDR; int curlen = clen;
            for (int layer = r->hops - 1; layer >= 0; layer--) {
                unsigned char *dst = (layer % 2 == 0) ? tmp1 : tmp2;
                int out = aead(0, layer, seq, aad, 16, cur, curlen, dst);
                if (out < 0) { ok = 0; break; }
                cur = dst; curlen = out;
            }
            if (ok && ((int)plen != curlen || cur[0] != (unsigned char)(seq & 0xff))) ok = 0;
        }
        if (!ok) { r->verify_fail++; continue; }
        if (r->seen[seq]) r->dup++;
        else { r->seen[seq] = 1; r->received++; r->bytes_ok += plen;
               double ts; memcpy(&ts, buf + 16, 8);
               if (r->rx_lat && ts > 0) r->rx_lat[r->n_rx_lat++] = (now_s() - ts) * 1000.0; }
        unsigned char ack[ACK2_LEN];
        int alen = build_ack(r->seen, r->total, ack);
        sendto(r->sock, ack, alen, MSG_DONTWAIT, (struct sockaddr *)&src.ss, src.len);
    }
    return NULL;
}


/* ---- hop-local ACK relay (ack_hop mode) ----
 * One relay per hop between impairment proxies. Relay i peels AEAD
 * layer (hops-1-i) with full tag verify, buffers the peeled frame
 * (bounded), ACKs ONLY its upstream link (cum+SACK of frames it has
 * buffered), and retransmits downstream from its buffer on the
 * downstream link's SACK/RTO. Downstream ACKs never travel past the
 * relay: upstream hops/sender never see the downstream SACK bitmap.
 * The relay still observes prev/next peer, timing, sizes, count and
 * its own link loss pattern; for hops=1 it sees plaintext. ACKs here
 * are unauthenticated by default; --ack-auth=hmac authenticates them
 * (ACK2, see above; per-run bench key, not per-link). No anonymity claim. */
typedef struct {
    int up_sock, down_sock; Addr down_proxy_addr;
    int total, hops, layer, frame; double rate_Bps, link_rtt_s; long window, buf_cap_frames;
    long verify_fail, retx, buffer_drops, dup, acked_down_count, ack_auth_fail;
    volatile int stop;
} Relay;
static void send_ack(int sock, const Addr *dst, const unsigned char *seen, int total) {
    unsigned char ack[ACK2_LEN];
    int alen = build_ack(seen, total, ack);
    sendto(sock, ack, alen, MSG_DONTWAIT, (struct sockaddr *)&dst->ss, dst->len);
}
static void *relay_thread(void *arg) {
    Relay *r = arg;
    unsigned char buf[MAXPKT], peeled[MAXPKT];
    unsigned char *seen = calloc(r->total, 1), *acked_down = calloc(r->total, 1), *sent_down = calloc(r->total, 1);
    unsigned char **buffer = calloc(r->total, sizeof(char *)); int *buffer_len = calloc(r->total, sizeof(int));
    double *last_send = calloc(r->total, sizeof(double));
    Addr up_peer; int have_up = 0;
    long buffered = 0, inflight = 0; int scan = 0;
    double pace = 4.0 * r->frame, pace_last = now_s();
    double rto = fmax(2.5 * r->link_rtt_s, 0.050);
    while (!r->stop) {
        struct pollfd pf[2] = {{r->up_sock, POLLIN, 0}, {r->down_sock, POLLIN, 0}};
        if (poll(pf, 2, 1) > 0) {
            if (pf[0].revents & POLLIN) { /* data from upstream */
                Addr src; src.len = sizeof src.ss;
                int n = recvfrom(r->up_sock, buf, sizeof buf, 0, (struct sockaddr *)&src.ss, &src.len);
                if (n >= HDR) {
                    up_peer = src; have_up = 1;
                    uint32_t seq, total, plen;
                    memcpy(&seq, buf + 4, 4); memcpy(&total, buf + 8, 4); memcpy(&plen, buf + 12, 4);
                    if ((int)seq < r->total) {
                        if (seen[seq]) { r->dup++; }
                        else if (buffered >= r->buf_cap_frames) { r->buffer_drops++; }
                        else {
                            unsigned char aad[16]; make_aad(aad, seq, total, plen, r->hops);
                            int out = aead(0, r->layer, seq, aad, 16, buf + HDR, n - HDR, peeled);
                            if (out < 0) { r->verify_fail++; }
                            else {
                                buffer[seq] = malloc(HDR + out); buffer_len[seq] = HDR + out;
                                memcpy(buffer[seq], buf, HDR); memcpy(buffer[seq] + HDR, peeled, out);
                                seen[seq] = 1; buffered++;
                            }
                        }
                        if (seen[seq]) send_ack(r->up_sock, &up_peer, seen, r->total);
                    }
                }
            }
            if (pf[1].revents & POLLIN) { /* ACK from downstream link only */
                unsigned char ack[ACK2_LEN]; int n;
                while ((n = recv(r->down_sock, ack, sizeof ack, MSG_DONTWAIT)) > 0) {
                    uint32_t cum; int pr = parse_ack(ack, n, &cum);
                    if (pr < 0) { r->ack_auth_fail++; continue; }
                    if (!pr) continue;
                    for (uint32_t s2 = 0; s2 < cum && s2 < (uint32_t)r->total; s2++)
                        if (!acked_down[s2] && seen[s2]) { acked_down[s2] = 1; r->acked_down_count++; inflight -= r->frame; buffered--; free(buffer[s2]); buffer[s2] = NULL; }
                    for (int b = 0; b < 1024 && cum + b < (uint32_t)r->total; b++)
                        if ((ack[8 + b / 8] >> (b % 8)) & 1) {
                            uint32_t s2 = cum + b;
                            if (!acked_down[s2] && seen[s2]) { acked_down[s2] = 1; r->acked_down_count++; inflight -= r->frame; buffered--; free(buffer[s2]); buffer[s2] = NULL; }
                        }
                }
            }
        }
        if (inflight < 0) inflight = 0;
        double t = now_s();
        pace += (t - pace_last) * r->rate_Bps; pace_last = t;
        double cap = fmax(4.0 * r->frame, r->rate_Bps * 0.004); if (pace > cap) pace = cap;
        int progress = 1;
        while (progress) {
            progress = 0; t = now_s();
            int cand = -1, is_retx = 0;
            while (scan < r->total && acked_down[scan]) scan++;
            for (int s2 = scan; s2 < r->total; s2++) {
                if (acked_down[s2] || !sent_down[s2] || !buffer[s2]) continue;
                double age = t - last_send[s2]; int later = 0;
                for (int s3 = s2 + 1; s3 < r->total && s3 < s2 + 64 && later < 3; s3++) if (acked_down[s3]) later++;
                if (age >= rto || (later >= 3 && age >= r->link_rtt_s * 1.5)) { cand = s2; is_retx = 1; break; }
            }
            if (cand < 0 && inflight + r->frame <= r->window)
                for (int s2 = scan; s2 < r->total; s2++)
                    if (seen[s2] && buffer[s2] && !sent_down[s2] && !acked_down[s2]) { cand = s2; break; }
            if (cand < 0) break;
            if (pace < (is_retx ? r->frame / 2 : r->frame)) break;
            int rc = sendto(r->down_sock, buffer[cand], buffer_len[cand], MSG_DONTWAIT,
                            (struct sockaddr *)&r->down_proxy_addr.ss, r->down_proxy_addr.len);
            if (rc < 0 && errno == EAGAIN) break;
            if (rc < 0) break;
            pace -= buffer_len[cand];
            if (is_retx) r->retx++; else { sent_down[cand] = 1; inflight += r->frame; }
            last_send[cand] = t; progress = 1;
        }
        (void)have_up;
    }
    return NULL;
}

static char unix_paths[32][108]; static int n_unix_paths;
/* UDP local address for bind_addr: explicit --bind-ip wins; split tx/rx
 * default to INADDR_ANY (kernel picks the veth source; binding loopback
 * and sending to the peer netns fails EINVAL and rx never receives);
 * combined mode keeps loopback. Only rx binds --port; tx is ephemeral. */
static uint32_t udp_bind_saddr(void) {
    if (cfg.bind_ip[0]) return inet_addr(cfg.bind_ip);
    return cfg.role ? htonl(INADDR_ANY) : htonl(INADDR_LOOPBACK);
}
static int bind_addr(const char *role, Addr *addr) {
    int bufsz = 8 * 1024 * 1024;
    if (cfg.transport == 1) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        struct sockaddr_in *a = (struct sockaddr_in *)&addr->ss;
        memset(a, 0, sizeof *a);
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = udp_bind_saddr();
        a->sin_port = htons((uint16_t)(cfg.role == 2 ? cfg.port : 0));
        if (bind(s, (struct sockaddr *)a, sizeof *a) < 0) { perror("bind udp"); exit(1); }
        addr->len = sizeof *a; getsockname(s, (struct sockaddr *)a, &addr->len);
        return s;
    }
    /* AF_UNIX datagram: sandbox blocks IP UDP sendto with EPERM; unix
       datagrams preserve packet/loss/delay semantics (no IP stack). */
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
    struct sockaddr_un *a = (struct sockaddr_un *)&addr->ss;
    memset(a, 0, sizeof *a); a->sun_family = AF_UNIX;
    if (cfg.bind_path[0]) snprintf(a->sun_path, sizeof a->sun_path, "%s", cfg.bind_path);
    else snprintf(a->sun_path, sizeof a->sun_path, "/tmp/aegis-wan-%ld-%s.sock", (long)getpid(), role);
    unlink(a->sun_path);
    if (bind(s, (struct sockaddr *)a, sizeof *a) < 0) { perror("bind unix"); exit(1); }
    addr->len = sizeof *a;
    snprintf(unix_paths[n_unix_paths++], 108, "%s", a->sun_path);
    return s;
}
static double cpu_s(void) {
    struct rusage ru; getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6 + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
}
static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y);
}
static double pct(double *v, int n, double q) {
    if (!n) return 0;
    int i = (int)(q * (n - 1) + 0.5); return v[i];
}

static int selftest(void) {
    RAND_bytes(key, 32);
    unsigned char aad[16], plain[4096], c1[8192], c2[8192], out[8192];
    memset(plain, 0xA5, sizeof plain); make_aad(aad, 7, 10, 4096, 3);
    int n1 = aead(1, 0, 7, aad, 16, plain, 4096, c1);
    int n2 = aead(1, 1, 7, aad, 16, c1, n1, c2);
    int n3 = aead(1, 2, 7, aad, 16, c2, n2, c1);
    int m2 = aead(0, 2, 7, aad, 16, c1, n3, c2);
    int m1 = aead(0, 1, 7, aad, 16, c2, m2, c1);
    int m0 = aead(0, 0, 7, aad, 16, c1, m1, out);
    int good = (m0 == 4096 && memcmp(out, plain, 4096) == 0);
    c1[100] ^= 1; /* tamper outer layer ciphertext */
    int bad = aead(0, 2, 7, aad, 16, c1, n3, c2);
    /* regression: split tx must not bind loopback (peer is in another
     * netns; loopback-source sendto to it fails, rx receives nothing) */
    cfg.role = 1; cfg.bind_ip[0] = 0;
    int bind_ok = udp_bind_saddr() == htonl(INADDR_ANY);
    cfg.role = 0; bind_ok = bind_ok && udp_bind_saddr() == htonl(INADDR_LOOPBACK);
    snprintf(cfg.bind_ip, sizeof cfg.bind_ip, "10.99.0.1"); cfg.role = 1;
    bind_ok = bind_ok && udp_bind_saddr() == inet_addr("10.99.0.1");
    cfg.role = 0; cfg.bind_ip[0] = 0;
    /* ACK2: genuine verifies, tampered cum and legacy downgrade rejected */
    derive_ack_key(); cfg.ack_auth = 1;
    unsigned char seen[10] = {1,1,1,0,1,0,0,0,0,0}, ack[ACK2_LEN]; uint32_t cum = 99;
    int alen = build_ack(seen, 10, ack);
    int ack_ok = alen == ACK2_LEN && parse_ack(ack, alen, &cum) == 1 && cum == 3;
    ack[4] = 10; /* spoof: claim everything acked, stale tag */
    ack_ok = ack_ok && parse_ack(ack, alen, &cum) == -1;
    memcpy(ack, "ACK1", 4);
    ack_ok = ack_ok && parse_ack(ack, ACK_BODY, &cum) == -1; /* downgrade */
    cfg.ack_auth = 0;
    alen = build_ack(seen, 10, ack);
    ack_ok = ack_ok && alen == ACK_BODY && parse_ack(ack, alen, &cum) == 1 && cum == 3;
    printf("{\"selftest\":\"%s\",\"nested_roundtrip\":%d,\"tamper_rejected\":%d,\"split_bind_ok\":%d,\"ack_auth_ok\":%d}\n",
           (good && bad < 0 && bind_ok && ack_ok) ? "PASS" : "FAIL", good, bad < 0, bind_ok, ack_ok);
    return (good && bad < 0 && bind_ok && ack_ok) ? 0 : 1;
}

int main(int argc, char **argv) {
    cfg = (Cfg){.rate_mbps = 100, .rtt_ms = 50, .loss_pct = 0, .hops = 1,
                .mode = 1, .bytes = 8 * 1024 * 1024, .frame = 16384, .seed = 42, .impair = 1,
                .ge_p = 0.02, .ge_r = 0.20, .ge_loss_good = 0.001, .ge_loss_bad = 0.90};
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) return selftest();
        else if (!strncmp(argv[i], "--rate-mbps=", 12)) cfg.rate_mbps = atof(argv[i] + 12);
        else if (!strncmp(argv[i], "--rtt-ms=", 9)) cfg.rtt_ms = atof(argv[i] + 9);
        else if (!strncmp(argv[i], "--loss-pct=", 11)) cfg.loss_pct = atof(argv[i] + 11);
        else if (!strncmp(argv[i], "--hops=", 7)) cfg.hops = atoi(argv[i] + 7);
        else if (!strncmp(argv[i], "--bytes=", 8)) cfg.bytes = atol(argv[i] + 8);
        else if (!strncmp(argv[i], "--frame=", 8)) cfg.frame = atoi(argv[i] + 8);
        else if (!strncmp(argv[i], "--seed=", 7)) cfg.seed = strtoull(argv[i] + 7, NULL, 10);
        else if (!strcmp(argv[i], "--impair=off")) cfg.impair = 0;
        else if (!strcmp(argv[i], "--role=tx")) cfg.role = 1;
        else if (!strcmp(argv[i], "--role=rx")) cfg.role = 2;
        else if (!strncmp(argv[i], "--bind-ip=", 10)) snprintf(cfg.bind_ip, sizeof cfg.bind_ip, "%s", argv[i] + 10);
        else if (!strncmp(argv[i], "--peer-ip=", 10)) snprintf(cfg.peer_ip, sizeof cfg.peer_ip, "%s", argv[i] + 10);
        else if (!strncmp(argv[i], "--port=", 7)) cfg.port = atoi(argv[i] + 7);
        else if (!strncmp(argv[i], "--peer-port=", 12)) cfg.peer_port = atoi(argv[i] + 12);
        else if (!strncmp(argv[i], "--bind-path=", 12)) snprintf(cfg.bind_path, sizeof cfg.bind_path, "%s", argv[i] + 12);
        else if (!strncmp(argv[i], "--peer-path=", 12)) snprintf(cfg.peer_path, sizeof cfg.peer_path, "%s", argv[i] + 12);
        else if (!strcmp(argv[i], "--ack=hop")) cfg.ack_hop = 1;
        else if (!strcmp(argv[i], "--ack=e2e")) cfg.ack_hop = 0;
        else if (!strcmp(argv[i], "--ack-auth=hmac")) cfg.ack_auth = 1;
        else if (!strcmp(argv[i], "--ack-auth=off")) cfg.ack_auth = 0;
        else if (!strcmp(argv[i], "--transport=udp")) cfg.transport = 1;
        else if (!strcmp(argv[i], "--transport=unix")) cfg.transport = 0;
        else if (!strcmp(argv[i], "--loss-model=ge")) cfg.loss_model = 1;
        else if (!strcmp(argv[i], "--loss-model=bernoulli")) cfg.loss_model = 0;
        else if (!strncmp(argv[i], "--ge-p=", 7)) cfg.ge_p = atof(argv[i] + 7);
        else if (!strncmp(argv[i], "--ge-r=", 7)) cfg.ge_r = atof(argv[i] + 7);
        else if (!strncmp(argv[i], "--ge-loss-good=", 15)) cfg.ge_loss_good = atof(argv[i] + 15);
        else if (!strncmp(argv[i], "--ge-loss-bad=", 14)) cfg.ge_loss_bad = atof(argv[i] + 14);
        else if (!strncmp(argv[i], "--jitter-fwd-ms=", 16)) cfg.jitter_fwd_ms = atof(argv[i] + 16);
        else if (!strncmp(argv[i], "--jitter-rev-ms=", 16)) cfg.jitter_rev_ms = atof(argv[i] + 16);
        else if (!strncmp(argv[i], "--discovery-ms=", 15)) cfg.discovery_ms = atof(argv[i] + 15);
        else if (!strcmp(argv[i], "--cache=hit")) cfg.cache_hit = 1;
        else if (!strcmp(argv[i], "--cache=miss")) cfg.cache_hit = 0;
        else if (!strncmp(argv[i], "--mode=", 7)) {
            const char *m = argv[i] + 7;
            cfg.mode = !strcmp(m, "baseline") ? 0 : !strcmp(m, "multipath") ? 2 : 1;
        } else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    RAND_bytes(key, 32);
    if (cfg.role) { /* split tx/rx must share the bench key: derive from seed */
        uint64_t x = cfg.seed * 2654435761ULL + 0x9e3779b97f4a7c15ULL;
        for (int i = 0; i < 32; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; key[i] = (unsigned char)x; }
        if (cfg.impair) { fprintf(stderr, "split role requires --impair=off (tc netem is the impairment)\n"); return 2; }
        if (cfg.ack_hop || cfg.mode == 2) { fprintf(stderr, "split role: no ack=hop/multipath\n"); return 2; }
    }
    derive_ack_key(); /* after split seed derivation so both sides agree */
    int total = (int)((cfg.bytes + cfg.frame - 1) / cfg.frame);
    if (cfg.role == 2) { /* receiver process (rx netns) */
        Addr ra; Receiver rx = {.total = total, .hops = cfg.hops, .seen = calloc(total, 1),
                               .rx_lat = calloc(total, sizeof(double))};
        rx.sock = bind_addr("rx", &ra);
        pthread_t th; pthread_create(&th, NULL, receiver_thread, &rx);
        double t0 = now_s(), complete_at = 0;
        while (now_s() - t0 < 120) {
            if (rx.fin) break; /* tx acked everything: teardown done */
            if (rx.received == total) { if (!complete_at) complete_at = now_s();
                /* Grace must outlast a final-ACK loss burst: netem
                   gemodel transitions per packet and tail ACKs are
                   sparse (one per tx RTO), so a bad-state burst can
                   eat every ACK for seconds (lossy-mobile block0:
                   rx 3496/3496 dup10, tx never acked, validity
                   false). 2s was ~6 ACK chances; 30s is ~90 at the
                   baseline RTO. FIN normally ends this immediately,
                   so the long grace costs nothing on healthy runs. */
                if (now_s() - complete_at > 30.0) break; }
            struct timespec ts = {0, 20000000}; nanosleep(&ts, NULL);
        }
        rx.stop = 1; pthread_join(th, NULL);
        qsort(rx.rx_lat, rx.n_rx_lat, sizeof(double), cmp_double);
        printf("{\"role\":\"rx\",\"hops\":%d,\"bytes\":%ld,\"frames\":%d,\"received\":%ld,"
               "\"complete\":%d,\"dup\":%ld,\"verify_fail\":%ld,\"bytes_ok\":%ld,"
               "\"rx_lat_p50_ms\":%.2f,\"rx_lat_p95_ms\":%.2f,\"rx_lat_p99_ms\":%.2f,\"seed\":%llu}\n",
               cfg.hops, cfg.bytes, total, rx.received, rx.received == total, rx.dup,
               rx.verify_fail, rx.bytes_ok, pct(rx.rx_lat, rx.n_rx_lat, 0.50),
               pct(rx.rx_lat, rx.n_rx_lat, 0.95), pct(rx.rx_lat, rx.n_rx_lat, 0.99),
               (unsigned long long)cfg.seed);
        for (int i = 0; i < n_unix_paths; i++) unlink(unix_paths[i]);
        return rx.received == total && rx.verify_fail == 0 ? 0 : 1;
    }
    if (cfg.cache_hit) {
        /* D cache-hit: discovery (control only) then local AEAD open of
           cached sealed frames; NO bulk bytes on the wire. Labelled
           local serve, never averaged with miss. */
        double cpu0 = cpu_s(), t0 = now_s();
        if (cfg.discovery_ms > 0) { struct timespec ts = {0, (long)(cfg.discovery_ms * 1e6)}; nanosleep(&ts, NULL); }
        unsigned char *plain = malloc(cfg.frame + 64), *sealed = malloc(cfg.frame + 64), *out = malloc(cfg.frame + 64);
        double *lat = calloc(total, sizeof(double)); long vfail = 0;
        for (int seq = 0; seq < total; seq++) {
            int plen = (seq == total - 1 && cfg.bytes % cfg.frame) ? (int)(cfg.bytes % cfg.frame) : cfg.frame;
            memset(plain, seq & 0xff, plen);
            unsigned char aad[16]; make_aad(aad, seq, total, plen, cfg.hops > 0 ? cfg.hops : 1);
            int n = aead(1, 0, seq, aad, 16, plain, plen, sealed);
            double ts0 = now_s();
            int m = n > 0 ? aead(0, 0, seq, aad, 16, sealed, n, out) : -1;
            lat[seq] = (now_s() - ts0) * 1000.0;
            if (m != plen || memcmp(out, plain, plen)) vfail++;
        }
        double wall = now_s() - t0, cpu = cpu_s() - cpu0;
        qsort(lat, total, sizeof(double), cmp_double);
        printf("{\"rate_mbps\":%.1f,\"rtt_ms\":%.1f,\"loss_pct\":%.2f,\"hops\":%d,\"mode\":\"cache-hit-local\","
               "\"impair\":\"none-local\",\"transport\":\"none\",\"bytes\":%ld,\"frames\":%d,\"complete\":%d,\"wall_s\":%.3f,"
               "\"goodput_mbps\":%.2f,\"verify_fail\":%ld,\"lat_p50_ms\":%.3f,\"lat_p95_ms\":%.3f,\"lat_p99_ms\":%.3f,"
               "\"lat_rx_p50_ms\":%.3f,\"lat_rx_p95_ms\":%.3f,\"cpu_pct_one_core\":%.1f,\"seed\":%llu,"
               "\"loss_model\":\"%s\",\"ge_mean_loss_pct\":%.3f,\"jitter_fwd_ms\":%.2f,\"jitter_rev_ms\":%.2f,\"discovery_ms\":%.2f,\"cache\":\"hit\",\"wire_bulk_bytes\":0}\n",
               cfg.rate_mbps, cfg.rtt_ms, cfg.loss_pct, cfg.hops, cfg.bytes, total, vfail == 0,
               wall, cfg.bytes * 8.0 / wall / 1e6, vfail,
               pct(lat, total, 0.50), pct(lat, total, 0.95), pct(lat, total, 0.99),
               pct(lat, total, 0.50), pct(lat, total, 0.95),
               wall > 0 ? cpu / wall * 100.0 : 0, (unsigned long long)cfg.seed,
               cfg.loss_model ? "ge" : "bernoulli",
               cfg.loss_model ? 100.0 * (cfg.ge_p / (cfg.ge_p + cfg.ge_r)) * cfg.ge_loss_bad
                                + 100.0 * (cfg.ge_r / (cfg.ge_p + cfg.ge_r)) * cfg.ge_loss_good : cfg.loss_pct,
               cfg.jitter_fwd_ms, cfg.jitter_rev_ms, cfg.discovery_ms);
        return vfail == 0 ? 0 : 1;
    }
    int npaths = cfg.mode == 2 ? 2 : 1;
    double rate_Bps = cfg.rate_mbps * 1e6 / 8.0;
    double bdp = rate_Bps * cfg.rtt_ms / 1000.0;
    long window = (long)(bdp * 1.25 > 4.0 * cfg.frame ? bdp * 1.25 : 4.0 * cfg.frame);
    if (window > 16L * 1024 * 1024) window = 16L * 1024 * 1024;

    if (cfg.ack_hop && (cfg.hops < 1 || cfg.hops > 3 || cfg.mode != 1)) {
        fprintf(stderr, "--ack=hop requires --hops=1..3 and --mode=recovery\n"); return 2;
    }
    int nlinks = cfg.ack_hop ? cfg.hops + 1 : npaths;
    /* Per-link loss compounded to the paired end-to-end loss; per-link
       delay splits the paired RTT. Each link is shaped at full rate. */
    double link_loss = cfg.ack_hop ? 1.0 - pow(1.0 - cfg.loss_pct / 100.0, 1.0 / nlinks)
                                   : cfg.loss_pct / 100.0;
    Addr recv_addr; memset(&recv_addr, 0, sizeof recv_addr);
    Receiver rx = {.total = total, .hops = cfg.ack_hop ? 0 : cfg.hops, .seen = calloc(total, 1),
                   .rx_lat = calloc(total, sizeof(double))};
    pthread_t rx_th;
    if (!cfg.role) { rx.sock = bind_addr("rx", &recv_addr); pthread_create(&rx_th, NULL, receiver_thread, &rx); }

    Relay relays[3]; pthread_t rl_th[3]; Addr relay_up_addr[3];
    for (int i = 0; i < (cfg.ack_hop ? cfg.hops : 0); i++) {
        memset(&relays[i], 0, sizeof(Relay));
        char role[16]; snprintf(role, sizeof role, "rl%d-up", i);
        relays[i].up_sock = bind_addr(role, &relay_up_addr[i]);
        Addr tmp; snprintf(role, sizeof role, "rl%d-dn", i);
        relays[i].down_sock = bind_addr(role, &tmp);
        relays[i].total = total; relays[i].hops = cfg.hops;
        relays[i].layer = cfg.hops - 1 - i; relays[i].frame = cfg.frame;
        relays[i].rate_Bps = rate_Bps;
        relays[i].link_rtt_s = cfg.rtt_ms / 1000.0 / nlinks;
        relays[i].window = window;
        relays[i].buf_cap_frames = window / cfg.frame + 64;
    }
    Proxy proxies[4]; pthread_t px_th[4]; int sender_sock[2]; Addr proxy_addr[4];
    if (cfg.role == 1) { /* tx process: send straight to the rx peer across the veth */
        memset(proxies, 0, sizeof proxies); memset(&proxy_addr[0], 0, sizeof(Addr));
        if (cfg.transport == 1) {
            struct sockaddr_in *a = (struct sockaddr_in *)&proxy_addr[0].ss;
            if (!cfg.peer_ip[0] || !cfg.peer_port) { fprintf(stderr, "tx udp needs --peer-ip/--peer-port\n"); return 2; }
            a->sin_family = AF_INET; a->sin_addr.s_addr = inet_addr(cfg.peer_ip);
            a->sin_port = htons((uint16_t)cfg.peer_port); proxy_addr[0].len = sizeof *a;
        } else {
            struct sockaddr_un *a = (struct sockaddr_un *)&proxy_addr[0].ss;
            if (!cfg.peer_path[0] || !cfg.bind_path[0]) { fprintf(stderr, "tx unix needs --peer-path/--bind-path\n"); return 2; }
            a->sun_family = AF_UNIX; snprintf(a->sun_path, sizeof a->sun_path, "%s", cfg.peer_path);
            proxy_addr[0].len = sizeof *a;
        }
    }
    for (int i = 0; i < (cfg.role ? 0 : nlinks); i++) {
        memset(&proxies[i], 0, sizeof(Proxy));
        char role[16]; snprintf(role, sizeof role, "px%d-in", i);
        proxies[i].in_sock = bind_addr(role, &proxy_addr[i]);
        Addr tmp; snprintf(role, sizeof role, "px%d-out", i);
        proxies[i].out_sock = bind_addr(role, &tmp);
        proxies[i].recv_addr = (cfg.ack_hop && i < cfg.hops) ? relay_up_addr[i] : recv_addr;
        proxies[i].rate_Bps = cfg.ack_hop ? rate_Bps : rate_Bps / npaths;
        proxies[i].delay_s = cfg.rtt_ms / 2000.0 / (cfg.ack_hop ? nlinks : 1);
        proxies[i].loss = link_loss;
        proxies[i].rng_fwd = cfg.seed * 2654435761ULL + 1 + i * 999983ULL;
        proxies[i].rng_rev = cfg.seed * 40503ULL + 7 + i * 99991ULL;
        proxies[i].rng_jit_fwd = cfg.seed * 2246822519ULL + 13 + i * 3266489917ULL;
        proxies[i].rng_jit_rev = cfg.seed * 3266489917ULL + 29 + i * 668265263ULL;
        proxies[i].queue_cap = (long)(bdp * 4 / npaths) + 1024 * 1024;
        pthread_create(&px_th[i], NULL, proxy_thread, &proxies[i]);
    }
    for (int i = 0; i < (cfg.ack_hop ? cfg.hops : 0); i++) {
        relays[i].down_proxy_addr = proxy_addr[i + 1];
        pthread_create(&rl_th[i], NULL, relay_thread, &relays[i]);
    }
    for (int i = 0; i < npaths; i++) {
        Addr sa; char srole[16]; snprintf(srole, sizeof srole, "tx%d", i); sender_sock[i] = bind_addr(srole, &sa);
    }

    /* sender state */
    unsigned char *acked = calloc(total, 1), *sent = calloc(total, 1);
    double *first_send = calloc(total, sizeof(double)), *last_send = calloc(total, sizeof(double));
    double *lat = calloc(total, sizeof(double)); int nlat = 0;
    unsigned char **sealed = calloc(total, sizeof(char *)); int *sealed_len = calloc(total, sizeof(int));
    long inflight = 0, retx = 0, sent_pkts = 0;
    int next_new = 0, acked_count = 0, scan_start = 0;
    double pace_tokens[2] = {4.0 * cfg.frame, 4.0 * cfg.frame}, pace_last = now_s();
    double rto = cfg.mode == 0 ? fmax(4 * cfg.rtt_ms / 1000.0, 0.250)
                               : fmax(2.5 * cfg.rtt_ms / 1000.0, 0.050);
    double cpu0 = cpu_s(), t0 = now_s(), last_new_sent = t0, deadline = t0 + 120;
    if (cfg.discovery_ms > 0) { /* PIR control/discovery phase, counted in wall/goodput */
        struct timespec ts = {0, (long)(cfg.discovery_ms * 1e6)}; nanosleep(&ts, NULL);
        last_new_sent = now_s(); }
    unsigned char plain[MAXPKT], tmp1[MAXPKT], tmp2[MAXPKT];

    while (!(acked_count == total && (cfg.role || rx.received == total)) && now_s() < deadline) {
        double t = now_s();
        /* pacing refill */
        if (cfg.mode != 0) {
            for (int i = 0; i < npaths; i++) {
                pace_tokens[i] += (t - pace_last) * (rate_Bps / npaths) * 1.0;
                double cap = fmax(4.0 * cfg.frame, rate_Bps / npaths * 0.004); if (pace_tokens[i] > cap) pace_tokens[i] = cap;
            }
        }
        pace_last = t;
        /* collect ACKs */
        struct pollfd pf[2];
        for (int i = 0; i < npaths; i++) { pf[i].fd = sender_sock[i]; pf[i].events = POLLIN; pf[i].revents = 0; }
        if (poll(pf, npaths, 1) > 0) {
            for (int i = 0; i < npaths; i++) if (pf[i].revents & POLLIN) {
                unsigned char ack[ACK2_LEN]; int n;
                while ((n = recv(sender_sock[i], ack, sizeof ack, MSG_DONTWAIT)) > 0) {
                    uint32_t cum; int pr = parse_ack(ack, n, &cum);
                    if (pr < 0) { ack_auth_fail++; continue; }
                    if (!pr) continue;
                    for (uint32_t s = scan_start; s < cum && s < (uint32_t)total; s++)
                        if (!acked[s]) { acked[s] = 1; acked_count++; inflight -= cfg.frame;
                                         lat[nlat++] = (now_s() - first_send[s]) * 1000.0; }
                    for (int b = 0; b < 1024 && cum + b < (uint32_t)total; b++)
                        if ((ack[8 + b / 8] >> (b % 8)) & 1) {
                            uint32_t s = cum + b;
                            if (!acked[s]) { acked[s] = 1; acked_count++; inflight -= cfg.frame;
                                             lat[nlat++] = (now_s() - first_send[s]) * 1000.0; }
                        }
                }
            }
        }
        if (inflight < 0) inflight = 0;
        /* decide sends: retransmits first (oldest hole), then new */
        int progress = 1;
        while (progress && acked_count < total) {
            progress = 0;
            t = now_s();
            int cand = -1, is_retx = 0;
            while (scan_start < next_new && acked[scan_start]) scan_start++;
            for (int s = scan_start; s < next_new; s++) {
                if (acked[s] || !sent[s]) continue;
                double age = t - last_send[s];
                int hole = 0;
                if (cfg.mode != 0) { /* SACK hole: >=3 later frames acked */
                    int later = 0;
                    for (int s2 = s + 1; s2 < next_new && s2 < s + 64 && later < 3; s2++) if (acked[s2]) later++;
                    hole = later >= 3;
                }
                if (age >= rto || (hole && age >= cfg.rtt_ms / 1000.0 * 1.5)) { cand = s; is_retx = 1; break; }
            }
            if (cand < 0 && next_new < total && inflight + cfg.frame <= window) cand = next_new;
            if (cand < 0) break;
            int path = cfg.mode == 2 ? (is_retx ? (cand + 1) % 2 : cand % 2) : 0;
            if (cfg.mode != 0 && pace_tokens[path] < cfg.frame && !is_retx) break;
            if (cfg.mode != 0 && pace_tokens[path] < cfg.frame / 2 && is_retx) break;
            /* seal on first send, cache for retx */
            if (!sealed[cand]) {
                int plen = cfg.frame;
                if (cand == total - 1 && cfg.bytes % cfg.frame) plen = cfg.bytes % cfg.frame;
                memset(plain, cand & 0xff, plen);
                unsigned char aad[16]; make_aad(aad, cand, total, plen, cfg.hops);
                const unsigned char *cur = plain; int curlen = plen;
                for (int layer = 0; layer < cfg.hops; layer++) {
                    unsigned char *dst = (layer % 2 == 0) ? tmp1 : tmp2;
                    curlen = aead(1, layer, cand, aad, 16, cur, curlen, dst);
                    cur = dst;
                }
                sealed[cand] = malloc(HDR + curlen);
                memcpy(sealed[cand], "AEG1", 4);
                uint32_t v = cand; memcpy(sealed[cand] + 4, &v, 4);
                v = total; memcpy(sealed[cand] + 8, &v, 4);
                v = plen; memcpy(sealed[cand] + 12, &v, 4);
                memcpy(sealed[cand] + HDR, cur, curlen);
                sealed_len[cand] = HDR + curlen;
            }
            if (!is_retx) { double ts = now_s(); memcpy(sealed[cand] + 16, &ts, 8); } /* header ts = first send; rx_lat is first-send->arrival */
            int src_rc = sendto(sender_sock[path], sealed[cand], sealed_len[cand], MSG_DONTWAIT,
                   (struct sockaddr *)&proxy_addr[path].ss, proxy_addr[path].len);
            if (src_rc < 0 && errno == EAGAIN) break; /* retry next loop */
            if (src_rc < 0) { perror("sendto (transport unavailable?)"); return 1; }
            if (cfg.mode != 0) pace_tokens[path] -= sealed_len[cand];
            sent_pkts++;
            if (is_retx) retx++;
            else { sent[cand] = 1; first_send[cand] = t; inflight += cfg.frame; next_new++; last_new_sent = t; }
            last_send[cand] = t;
            progress = 1;
        }
    }
    double wall = now_s() - t0, cpu = cpu_s() - cpu0;
    int complete = acked_count == total && (cfg.role || rx.received == total);
    if (cfg.role == 1 && acked_count == total) { /* split tx teardown:
        tell rx it may stop ACKing dups. Sent after wall is measured
        (wall = until acked complete, unchanged), identical for both
        arms; copies because FIN itself crosses the lossy path -- if
        every copy is lost rx falls back to its bounded grace. */
        unsigned char fin[8]; memcpy(fin, "FIN1", 4);
        uint32_t ft = (uint32_t)total; memcpy(fin + 4, &ft, 4);
        for (int i = 0; i < 16; i++)
            sendto(sender_sock[0], fin, sizeof fin, MSG_DONTWAIT,
                   (struct sockaddr *)&proxy_addr[0].ss, proxy_addr[0].len);
    }
    { struct timespec ts={0,20000000}; nanosleep(&ts,NULL); }
    rx.stop = 1; for (int i = 0; i < (cfg.role ? 0 : nlinks); i++) proxies[i].stop = 1;
    for (int i = 0; i < (cfg.ack_hop ? cfg.hops : 0); i++) relays[i].stop = 1;
    if (!cfg.role) pthread_join(rx_th, NULL);
    for (int i = 0; i < (cfg.role ? 0 : nlinks); i++) pthread_join(px_th[i], NULL);
    for (int i = 0; i < (cfg.ack_hop ? cfg.hops : 0); i++) pthread_join(rl_th[i], NULL);
    qsort(lat, nlat, sizeof(double), cmp_double);
    long drop_loss = 0, drop_tail = 0, ack_drop = 0;
    long relay_retx = 0, relay_vfail = 0, relay_buf_drops = 0;
    for (int i = 0; i < (cfg.ack_hop ? cfg.hops : 0); i++) {
        relay_retx += relays[i].retx; relay_vfail += relays[i].verify_fail;
        relay_buf_drops += relays[i].buffer_drops;
        ack_auth_fail += relays[i].ack_auth_fail;
    }
    qsort(rx.rx_lat, rx.n_rx_lat, sizeof(double), cmp_double);
    for (int i = 0; i < (cfg.role ? 0 : nlinks); i++) {
        drop_loss += proxies[i].fwd_drop_loss; drop_tail += proxies[i].fwd_drop_tail;
        ack_drop += proxies[i].rev_drop_loss;
    }
    const char *mode_name = cfg.mode == 0 ? "baseline" : cfg.mode == 2 ? "multipath" : "recovery";
    printf("{\"role\":\"%s\",\"rate_mbps\":%.1f,\"rtt_ms\":%.1f,\"loss_pct\":%.2f,\"hops\":%d,\"mode\":\"%s\","
           "\"impair\":\"%s\",\"transport\":\"%s\",\"bytes\":%ld,\"frames\":%d,\"complete\":%d,\"wall_s\":%.3f,"
           "\"goodput_mbps\":%.2f,\"window_bytes\":%ld,\"bdp_bytes\":%.0f,\"retx\":%ld,"
           "\"sent_pkts\":%ld,\"drop_loss\":%ld,\"drop_tail\":%ld,\"ack_drop\":%ld,"
           "\"dup\":%ld,\"verify_fail\":%ld,\"ack_scope\":\"%s\",\"links\":%d,"
           "\"per_link_loss_pct\":%.3f,\"relay_retx\":%ld,\"relay_verify_fail\":%ld,"
           "\"relay_buffer_drops\":%ld,\"ack_auth\":\"%s\",\"ack_bytes\":%d,\"ack_auth_fail\":%ld,"
           "\"lat_rx_p50_ms\":%.2f,\"lat_rx_p95_ms\":%.2f,"
           "\"lat_rx_p99_ms\":%.2f,\"lat_p50_ms\":%.2f,\"lat_p95_ms\":%.2f,"
           "\"lat_p99_ms\":%.2f,\"drain_ms\":%.1f,\"cpu_pct_one_core\":%.1f,\"seed\":%llu,"
           "\"loss_model\":\"%s\",\"ge_mean_loss_pct\":%.3f,\"ge_bad_fwd_pkts\":%ld,"
           "\"jitter_fwd_ms\":%.2f,\"jitter_rev_ms\":%.2f,\"discovery_ms\":%.2f,\"cache\":\"miss\",\"wire_bulk_bytes\":%ld}\n",
           cfg.role == 1 ? "tx" : "combined", cfg.rate_mbps, cfg.rtt_ms, cfg.loss_pct, cfg.hops, mode_name,
           cfg.impair ? "userspace-proxy" : "off-external-netem", cfg.transport ? "udp-ip" : "unix-dgram", cfg.bytes, total, complete,
           wall, cfg.bytes * 8.0 / wall / 1e6, window, bdp, retx, sent_pkts,
           drop_loss, drop_tail, ack_drop, rx.dup, rx.verify_fail + relay_vfail,
           cfg.ack_hop ? "hop" : "e2e", nlinks, link_loss * 100.0,
           relay_retx, relay_vfail, relay_buf_drops,
           cfg.ack_auth ? "hmac-sha256-128" : "off", cfg.ack_auth ? ACK2_LEN : ACK_BODY, ack_auth_fail,
           pct(rx.rx_lat, rx.n_rx_lat, 0.50), pct(rx.rx_lat, rx.n_rx_lat, 0.95),
           pct(rx.rx_lat, rx.n_rx_lat, 0.99),
           pct(lat, nlat, 0.50), pct(lat, nlat, 0.95), pct(lat, nlat, 0.99),
           (t0 + wall - last_new_sent) * 1000.0, wall > 0 ? cpu / wall * 100.0 : 0,
           (unsigned long long)cfg.seed,
           cfg.loss_model ? "ge" : "bernoulli",
           cfg.loss_model ? 100.0 * (cfg.ge_p / (cfg.ge_p + cfg.ge_r)) * cfg.ge_loss_bad
                            + 100.0 * (cfg.ge_r / (cfg.ge_p + cfg.ge_r)) * cfg.ge_loss_good
                          : cfg.loss_pct,
           proxies[0].ge_bad_fwd_pkts,
           cfg.jitter_fwd_ms, cfg.jitter_rev_ms, cfg.discovery_ms, cfg.bytes);
    for (int i = 0; i < n_unix_paths; i++) unlink(unix_paths[i]);
    return complete && rx.verify_fail == 0 && relay_vfail == 0 ? 0 : 1;
}
