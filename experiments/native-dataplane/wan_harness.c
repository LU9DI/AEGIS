/* AEGIS WAN harness (experiment, clean-room, synthetic payloads only).
 *
 * Real datagram sockets through a userspace impairment proxy. Default
 * transport is AF_UNIX datagrams (this sandbox blocks IP UDP sendto
 * with EPERM and has no sch_netem); --transport=udp uses IP UDP
 * loopback for operator hosts. Unix datagrams preserve packet, loss,
 * delay and rate semantics but exclude the IP stack/NIC.
 * per-direction delay (RTT/2), seeded Bernoulli loss, token-bucket rate
 * cap and a bounded queue with tail drop. This is LABELLED USERSPACE
 * EMULATION, not netem and not WAN. For real netem on an operator host
 * see netem_operator.sh (runs this binary with --impair=off inside a
 * netns where tc netem/tbf shape lo).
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
#include <openssl/evp.h>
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
    long bytes; int frame; uint64_t seed; int impair; int transport; /*0 unix 1 udp*/
} Cfg;
static Cfg cfg;
static unsigned char key[32];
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

/* ---- impairment proxy (one per path) ---- */
typedef struct { struct sockaddr_storage ss; socklen_t len; } Addr;
typedef struct QItem { double release; int len; int is_ack; Addr dst; unsigned char buf[MAXPKT]; struct QItem *next; } QItem;
typedef struct {
    int in_sock, out_sock; Addr recv_addr, sender_addr; int have_sender;
    double rate_Bps, delay_s, loss; uint64_t rng_fwd, rng_rev;
    double next_token; long queue_bytes, queue_cap;
    long fwd_in, fwd_drop_loss, fwd_drop_tail, rev_in, rev_drop_loss;
    volatile int stop;
} Proxy;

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
                    if (cfg.impair && rng_unit(&p->rng_fwd) < p->loss) { p->fwd_drop_loss++; }
                    else if (cfg.impair && p->queue_bytes + n > p->queue_cap) { p->fwd_drop_tail++; }
                    else {
                        QItem *q = malloc(sizeof(QItem));
                        double t = now_s();
                        double rel = t + (cfg.impair ? p->delay_s : 0);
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
                    if (cfg.impair && rng_unit(&p->rng_rev) < p->loss) { p->rev_drop_loss++; }
                    else {
                        QItem *q = malloc(sizeof(QItem));
                        q->release = now_s() + (cfg.impair ? p->delay_s : 0);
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
    volatile int stop;
} Receiver;
static void *receiver_thread(void *arg) {
    Receiver *r = arg;
    unsigned char buf[MAXPKT], tmp1[MAXPKT], tmp2[MAXPKT];
    while (!r->stop) {
        struct pollfd pf = {r->sock, POLLIN, 0};
        if (poll(&pf, 1, 5) <= 0) continue;
        Addr src; src.len = sizeof src.ss;
        int n = recvfrom(r->sock, buf, sizeof buf, 0, (struct sockaddr *)&src.ss, &src.len);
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
        else { r->seen[seq] = 1; r->received++; r->bytes_ok += plen; }
        /* ACK: cum (first unseen) + 256-bit SACK from cum */
        uint32_t cum = 0; while (cum < (uint32_t)r->total && r->seen[cum]) cum++;
        unsigned char ack[4 + 4 + 128]; memcpy(ack, "ACK1", 4); memcpy(ack + 4, &cum, 4);
        memset(ack + 8, 0, 128);
        for (int i = 0; i < 1024 && cum + i < (uint32_t)r->total; i++)
            if (r->seen[cum + i]) ack[8 + i / 8] |= (1 << (i % 8));
        sendto(r->sock, ack, sizeof ack, MSG_DONTWAIT, (struct sockaddr *)&src.ss, src.len);
    }
    return NULL;
}

static char unix_paths[16][108]; static int n_unix_paths;
static int bind_addr(const char *role, Addr *addr) {
    int bufsz = 8 * 1024 * 1024;
    if (cfg.transport == 1) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        struct sockaddr_in *a = (struct sockaddr_in *)&addr->ss;
        memset(a, 0, sizeof *a);
        a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); a->sin_port = 0;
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
    snprintf(a->sun_path, sizeof a->sun_path, "/tmp/aegis-wan-%ld-%s.sock", (long)getpid(), role);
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
    printf("{\"selftest\":\"%s\",\"nested_roundtrip\":%d,\"tamper_rejected\":%d}\n",
           (good && bad < 0) ? "PASS" : "FAIL", good, bad < 0);
    return (good && bad < 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    cfg = (Cfg){.rate_mbps = 100, .rtt_ms = 50, .loss_pct = 0, .hops = 1,
                .mode = 1, .bytes = 8 * 1024 * 1024, .frame = 16384, .seed = 42, .impair = 1};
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
        else if (!strcmp(argv[i], "--transport=udp")) cfg.transport = 1;
        else if (!strcmp(argv[i], "--transport=unix")) cfg.transport = 0;
        else if (!strncmp(argv[i], "--mode=", 7)) {
            const char *m = argv[i] + 7;
            cfg.mode = !strcmp(m, "baseline") ? 0 : !strcmp(m, "multipath") ? 2 : 1;
        } else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    RAND_bytes(key, 32);
    int total = (int)((cfg.bytes + cfg.frame - 1) / cfg.frame);
    int npaths = cfg.mode == 2 ? 2 : 1;
    double rate_Bps = cfg.rate_mbps * 1e6 / 8.0;
    double bdp = rate_Bps * cfg.rtt_ms / 1000.0;
    long window = (long)(bdp * 1.25 > 4.0 * cfg.frame ? bdp * 1.25 : 4.0 * cfg.frame);
    if (window > 16L * 1024 * 1024) window = 16L * 1024 * 1024;

    Addr recv_addr;
    Receiver rx = {.total = total, .hops = cfg.hops, .seen = calloc(total, 1)};
    rx.sock = bind_addr("rx", &recv_addr);
    pthread_t rx_th; pthread_create(&rx_th, NULL, receiver_thread, &rx);

    Proxy proxies[2]; pthread_t px_th[2]; int sender_sock[2]; Addr proxy_addr[2];
    for (int i = 0; i < npaths; i++) {
        memset(&proxies[i], 0, sizeof(Proxy));
        char role[16]; snprintf(role, sizeof role, "px%d-in", i);
        proxies[i].in_sock = bind_addr(role, &proxy_addr[i]);
        Addr tmp; snprintf(role, sizeof role, "px%d-out", i);
        proxies[i].out_sock = bind_addr(role, &tmp);
        proxies[i].recv_addr = recv_addr;
        proxies[i].rate_Bps = rate_Bps / npaths;
        proxies[i].delay_s = cfg.rtt_ms / 2000.0;
        proxies[i].loss = cfg.loss_pct / 100.0;
        proxies[i].rng_fwd = cfg.seed * 2654435761ULL + 1 + i * 999983ULL;
        proxies[i].rng_rev = cfg.seed * 40503ULL + 7 + i * 99991ULL;
        proxies[i].queue_cap = (long)(bdp * 4 / npaths) + 1024 * 1024;
        pthread_create(&px_th[i], NULL, proxy_thread, &proxies[i]);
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
    unsigned char plain[MAXPKT], tmp1[MAXPKT], tmp2[MAXPKT];

    while (acked_count < total && now_s() < deadline) {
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
                unsigned char ack[136]; int n;
                while ((n = recv(sender_sock[i], ack, sizeof ack, MSG_DONTWAIT)) > 0) {
                    if (n < 136 || memcmp(ack, "ACK1", 4)) continue;
                    uint32_t cum; memcpy(&cum, ack + 4, 4);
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
            double ts = now_s(); memcpy(sealed[cand] + 16, &ts, 8);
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
    int complete = acked_count == total;
    { struct timespec ts={0,20000000}; nanosleep(&ts,NULL); }
    rx.stop = 1; for (int i = 0; i < npaths; i++) proxies[i].stop = 1;
    pthread_join(rx_th, NULL);
    for (int i = 0; i < npaths; i++) pthread_join(px_th[i], NULL);
    qsort(lat, nlat, sizeof(double), cmp_double);
    long drop_loss = 0, drop_tail = 0, ack_drop = 0;
    for (int i = 0; i < npaths; i++) {
        drop_loss += proxies[i].fwd_drop_loss; drop_tail += proxies[i].fwd_drop_tail;
        ack_drop += proxies[i].rev_drop_loss;
    }
    const char *mode_name = cfg.mode == 0 ? "baseline" : cfg.mode == 2 ? "multipath" : "recovery";
    printf("{\"rate_mbps\":%.1f,\"rtt_ms\":%.1f,\"loss_pct\":%.2f,\"hops\":%d,\"mode\":\"%s\","
           "\"impair\":\"%s\",\"transport\":\"%s\",\"bytes\":%ld,\"frames\":%d,\"complete\":%d,\"wall_s\":%.3f,"
           "\"goodput_mbps\":%.2f,\"window_bytes\":%ld,\"bdp_bytes\":%.0f,\"retx\":%ld,"
           "\"sent_pkts\":%ld,\"drop_loss\":%ld,\"drop_tail\":%ld,\"ack_drop\":%ld,"
           "\"dup\":%ld,\"verify_fail\":%ld,\"lat_p50_ms\":%.2f,\"lat_p95_ms\":%.2f,"
           "\"lat_p99_ms\":%.2f,\"drain_ms\":%.1f,\"cpu_pct_one_core\":%.1f,\"seed\":%llu}\n",
           cfg.rate_mbps, cfg.rtt_ms, cfg.loss_pct, cfg.hops, mode_name,
           cfg.impair ? "userspace-proxy" : "off-external-netem", cfg.transport ? "udp-ip" : "unix-dgram", cfg.bytes, total, complete,
           wall, cfg.bytes * 8.0 / wall / 1e6, window, bdp, retx, sent_pkts,
           drop_loss, drop_tail, ack_drop, rx.dup, rx.verify_fail,
           pct(lat, nlat, 0.50), pct(lat, nlat, 0.95), pct(lat, nlat, 0.99),
           (t0 + wall - last_new_sent) * 1000.0, wall > 0 ? cpu / wall * 100.0 : 0,
           (unsigned long long)cfg.seed);
    for (int i = 0; i < n_unix_paths; i++) unlink(unix_paths[i]);
    return complete && rx.verify_fail == 0 ? 0 : 1;
}
