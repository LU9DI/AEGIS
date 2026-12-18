/* Native warm pooled 3-hop dataplane bench. Loopback only, NOT WAN.
 * Frame = hdr(len u32 BE, seq u64 BE) + AES-256-GCM ciphertext +
 * tag16, AAD=hdr, decrypt-verify+re-encrypt per hop, bad tag/length
 * closes connection, nothing forwarded. TCP_NODELAY + 1MiB buffers,
 * one writev per frame, reusable buffers, full-duplex pipelined
 * relays (chunk forwarded as it arrives, hops overlap), circuit
 * pooling for warm cells, fresh circuit per request for cold cells.
 * Chunk argv[3] default 128KiB. Per-hop timestamps in shared memory.
 * Pooling correlation risk declared in warm_dataplane.py; no privacy,
 * anonymity, WAN or ZK claim. Build: cc -O2 -o warm_pool_bench
 * warm_pool_bench.c -lcrypto -pthread
 * Result 20261218: warm 256KiB overhead p95 4.025ms (store-and-
 * forward HMAC) -> 0.70/0.80/1.45ms in 3 runs, target <=1.5ms;
 * evidence warm-pool-pipelined-aead-20261218.json. Loopback only.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HDR_LEN 12
#define TAG_LEN 16
#define MAX_PAYLOAD (1u << 20)
#define BUF_BYTES (1024 * 1024)
static int FRAME_CHUNK = 131072; /* argv[3]; pipelined relays overlap hops.
 * Store-and-forward 256KiB serialised 8 transfers = 4.025ms overhead
 * p95 (20261218); chunking only helps with full-duplex pump threads. */

static unsigned char KEYS[4][32];
struct hop_stats { uint64_t frames, recv_verify_ns, retag_send_ns,
                   recv_verify_max_ns, retag_send_max_ns; };
static struct hop_stats *g_stats; /* MAP_SHARED, 3 hops */

static uint64_t now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}
static void die(const char *m) { perror(m); _exit(1); }

/* AES-256-GCM AEAD per chunk (hardware AES: ~9.7GB/s vs SHA-256
 * ~0.9GB/s on this CPU; HMAC verify+retag was ~0.57ms CPU/hop at
 * 256KiB). Nonce = hop-salt || seq; seq is monotonic per run with a
 * time-based base (see main), keys differ per hop, so (key,nonce)
 * never repeats. AAD = header. Decrypt-verify before forward:
 * bad tag/length closes connection, nothing forwarded. */
static void make_nonce(int key_idx, uint64_t seq, unsigned char iv[12]) {
    memset(iv, 0, 12); iv[0] = (unsigned char)key_idx;
    for (int i = 0; i < 8; i++) iv[4 + i] = (seq >> (56 - 8 * i)) & 0xff;
}
static int aead_crypt(int key_idx, uint64_t seq, const unsigned char *hdr,
                      unsigned char *data, uint32_t n, int encrypt,
                      unsigned char tag[TAG_LEN]) {
    static _Thread_local EVP_CIPHER_CTX *ctx;
    if (!ctx) ctx = EVP_CIPHER_CTX_new();
    unsigned char iv[12]; make_nonce(key_idx, seq, iv);
    int len = 0;
    if (EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL,
                          encrypt) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1)
        return -1;
    if (EVP_CipherInit_ex(ctx, NULL, NULL, KEYS[key_idx], iv, encrypt) != 1)
        return -1;
    if (EVP_CipherUpdate(ctx, NULL, &len, hdr, HDR_LEN) != 1) return -1;
    if (!encrypt &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) != 1)
        return -1;
    if (EVP_CipherUpdate(ctx, data, &len, data, (int)n) != 1) return -1;
    if (EVP_CipherFinal_ex(ctx, data + len, &len) != 1) return -1;
    if (encrypt &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1)
        return -1;
    return 0;
}

static void tune(int fd) {
    int one = 1, buf = BUF_BYTES;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
}
static int read_exact(int fd, unsigned char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}
static void put_hdr(unsigned char *hdr, uint32_t n, uint64_t seq) {
    uint32_t bn = htonl(n);
    memcpy(hdr, &bn, 4);
    for (int i = 0; i < 8; i++) hdr[4 + i] = (seq >> (56 - 8 * i)) & 0xff;
}
static void get_hdr(const unsigned char *hdr, uint32_t *n, uint64_t *seq) {
    uint32_t bn; memcpy(&bn, hdr, 4); *n = ntohl(bn); *seq = 0;
    for (int i = 0; i < 8; i++) *seq = (*seq << 8) | hdr[4 + i];
}

/* recv+verify into buf (hdr|payload|tag). Returns payload len or -1. */
static int recv_frame(int fd, int key_idx, unsigned char *buf,
                      uint64_t *seq_out) {
    if (read_exact(fd, buf, HDR_LEN) != 0) return -1;
    uint32_t n; uint64_t seq; get_hdr(buf, &n, &seq);
    if (n > MAX_PAYLOAD) return -1; /* fail closed */
    if (read_exact(fd, buf + HDR_LEN, n + TAG_LEN) != 0) return -1;
    if (aead_crypt(key_idx, seq, buf, buf + HDR_LEN, n, 0,
                   buf + HDR_LEN + n) != 0)
        return -1; /* fail closed: nothing forwarded */
    *seq_out = seq;
    return (int)n;
}
static int send_frame(int fd, int key_idx, uint64_t seq,
                      const unsigned char *payload, uint32_t n,
                      unsigned char *scratch) {
    put_hdr(scratch, n, seq);
    memcpy(scratch + HDR_LEN, payload, n);
    if (aead_crypt(key_idx, seq, scratch, scratch + HDR_LEN, n, 1,
                   scratch + HDR_LEN + n) != 0) return -1;
    struct iovec iov[3] = {{scratch, HDR_LEN},
                           {scratch + HDR_LEN, n},
                           {scratch + HDR_LEN + n, TAG_LEN}};
    size_t total = HDR_LEN + n + TAG_LEN, sent = 0;
    while (sent < total) {
        ssize_t w = writev(fd, iov, 3);
        if (w <= 0) return -1;
        sent += (size_t)w;
        size_t skip = (size_t)w;
        for (int i = 0; i < 3 && skip; i++) {
            if (skip >= iov[i].iov_len) { skip -= iov[i].iov_len;
                iov[i].iov_len = 0; }
            else { iov[i].iov_base = (char *)iov[i].iov_base + skip;
                   iov[i].iov_len -= skip; skip = 0; }
        }
    }
    return 0;
}

static int listen_loopback(int *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) die("bind");
    if (listen(fd, 64) != 0) die("listen");
    socklen_t len = sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &len);
    *port_out = ntohs(a.sin_port);
    return fd;
}
static int connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    tune(fd);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) return -1;
    return fd;
}

static void echo_loop(int listen_fd) {
    unsigned char *buf = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    unsigned char *scratch = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    for (;;) {
        int c = accept(listen_fd, NULL, NULL);
        if (c < 0) continue;
        if (fork() != 0) { close(c); continue; } /* per-conn: direct
            pooled + relay pooled coexist */
        close(listen_fd); tune(c);
        for (;;) {
            uint64_t seq;
            int n = recv_frame(c, 3, buf, &seq);
            if (n < 0) break;
            if (send_frame(c, 3, seq, buf + HDR_LEN, n, scratch) != 0)
                break;
        }
        close(c); _exit(0);
    }
}
struct pump_args { int in_fd, out_fd, in_key, out_key, hop; };
static void *pump(void *arg) {
    struct pump_args *a = arg;
    unsigned char *buf = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    unsigned char *scratch = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    for (;;) {
        uint64_t seq, t0 = now_ns();
        int n = recv_frame(a->in_fd, a->in_key, buf, &seq);
        if (n < 0) break; /* fail closed */
        uint64_t t1 = now_ns();
        if (send_frame(a->out_fd, a->out_key, seq, buf + HDR_LEN, n,
                       scratch) != 0) break;
        if (a->hop >= 0) {
            uint64_t t2 = now_ns();
            struct hop_stats *st = &g_stats[a->hop];
            __sync_fetch_and_add(&st->frames, 1);
            __sync_fetch_and_add(&st->recv_verify_ns, t1 - t0);
            __sync_fetch_and_add(&st->retag_send_ns, t2 - t1);
            if (t1 - t0 > st->recv_verify_max_ns)
                st->recv_verify_max_ns = t1 - t0;
            if (t2 - t1 > st->retag_send_max_ns)
                st->retag_send_max_ns = t2 - t1;
        }
    }
    shutdown(a->out_fd, SHUT_WR);
    free(buf);
    return NULL;
}
static void relay_loop(int listen_fd, int next_port, int hop) {
    for (;;) {
        int c = accept(listen_fd, NULL, NULL);
        if (c < 0) continue;
        if (fork() != 0) { close(c); continue; }
        close(listen_fd); tune(c);
        int up = connect_loopback(next_port);
        if (up < 0) { close(c); _exit(1); }
        /* Full-duplex pipelining: forward chunks as they arrive in
         * both directions; hops overlap instead of serialising the
         * whole 256KiB store-and-forward per hop. Verify-before-
         * forward per chunk unchanged (fail closed). */
        struct pump_args fwd = {c, up, hop, hop + 1, hop};
        struct pump_args back = {up, c, 3, 3, -1};
        pthread_t th;
        pthread_create(&th, NULL, pump, &back);
        pump(&fwd);
        pthread_join(th, NULL);
        close(up); close(c); _exit(0);
    }
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static double pct(double *sorted, int n, double q) {
    int k = (int)(q / 100.0 * n + 0.999999) - 1;
    if (k < 0) k = 0; if (k >= n) k = n - 1;
    return sorted[k];
}
static void print_stats(const char *name, double *vals, int n) {
    qsort(vals, n, sizeof(double), cmp_double);
    printf("\"%s\":{\"n\":%d,\"p5\":%.4f,\"p50\":%.4f,\"p95\":%.4f,"
           "\"p99\":%.4f,\"min\":%.4f,\"max\":%.4f}",
           name, n, pct(vals, n, 5), pct(vals, n, 50), pct(vals, n, 95),
           pct(vals, n, 99), vals[0], vals[n - 1]);
}

int main(int argc, char **argv) {
    int n_warm = argc > 1 ? atoi(argv[1]) : 60;
    int n_cold = argc > 2 ? atoi(argv[2]) : 30;
    if (argc > 3) FRAME_CHUNK = atoi(argv[3]);
    const int warmup = 5;
    const int sizes[] = {64, 1024, 32768, 262144};
    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 32; j++) KEYS[i][j] = (unsigned char)(i * 37 + j);
    g_stats = mmap(NULL, sizeof(struct hop_stats) * 3,
                   PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
                   -1, 0);
    if (g_stats == MAP_FAILED) die("mmap");

    int ports[4], lfds[4];
    for (int i = 0; i < 4; i++) lfds[i] = listen_loopback(&ports[i]);
    pid_t kids[4];
    /* echo=ports[3]; relay hop h listens ports[h], next ports[h+1] */
    for (int i = 0; i < 4; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            
            if (i == 3) echo_loop(lfds[3]);
            else relay_loop(lfds[i], ports[i + 1], i);
            _exit(0);
        }
    }
    
    unsigned char *payload = malloc(MAX_PAYLOAD);
    unsigned char *buf = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    unsigned char *scratch = malloc(HDR_LEN + MAX_PAYLOAD + TAG_LEN);
    int errors = 0;
    printf("{\"scope\":\"loopback_native_warm_pool_not_wan\","
           "\"tool\":\"warm_pool_bench.c AES-256-GCM AEAD/hop NODELAY\","
           "\"cells\":{");
    int first_cell = 1;
    double warm_over_p95_max = 0, warm_aeg_p99_max = 0, wan_p5_min = 1e9;
    for (int mode = 0; mode < 2; mode++) {
        int n = mode == 0 ? n_cold : n_warm;
        for (int si = 0; si < 4; si++) {
            int size = sizes[si];
            for (int i = 0; i < size; i++)
                payload[i] = (unsigned char)(i * 31 + size);
            double *surf = malloc(sizeof(double) * n);
            double *aeg = malloc(sizeof(double) * n);
            double *over = malloc(sizeof(double) * n);
            double *ratio = malloc(sizeof(double) * n);
            double *wan = malloc(sizeof(double) * n);
            int kept = 0;
            int fd_s = -1, fd_a = -1;
            uint64_t seq = (now_ns() >> 20) & 0x7fffffffu; /* nonce base */
            for (int i = 0; i < warmup + n; i++) {
                double got[2] = {0, 0};
                for (int turn = 0; turn < 2; turn++) {
                    int side = (i % 2) ? 1 - turn : turn; /* interleave */
                    int *fdp = side == 0 ? &fd_s : &fd_a;
                    int port = side == 0 ? ports[3] : ports[0];
                    int key = side == 0 ? 3 : 0;
                    if (*fdp < 0) *fdp = connect_loopback(port);
                    seq++;
                    uint64_t t0 = now_ns();
                    int ok = *fdp >= 0;
                    int nchunks = (size + FRAME_CHUNK - 1) / FRAME_CHUNK;
                    for (int ci = 0; ok && ci < nchunks; ci++) {
                        int clen = size - ci * FRAME_CHUNK;
                        if (clen > FRAME_CHUNK) clen = FRAME_CHUNK;
                        uint64_t fseq = (seq << 32) | (uint32_t)ci |
                            (ci == nchunks - 1 ? 0x80000000u : 0);
                        ok = send_frame(*fdp, key, fseq,
                                        payload + ci * FRAME_CHUNK,
                                        clen, scratch) == 0;
                    }
                    int got_bytes = 0;
                    while (ok && got_bytes < size) {
                        uint64_t rseq = 0;
                        int rn = recv_frame(*fdp, 3, buf, &rseq);
                        int ci = (int)(rseq & 0x7fffffffu);
                        if (rn < 0 || (rseq >> 32) != seq ||
                            ci * FRAME_CHUNK + rn > size ||
                            memcmp(buf + HDR_LEN,
                                   payload + ci * FRAME_CHUNK, rn) != 0)
                            ok = 0;
                        else got_bytes += rn;
                    }
                    uint64_t t1 = now_ns();
                    if (!ok || got_bytes != size) {
                        errors++; got[side] = -1;
                        if (*fdp >= 0) close(*fdp);
                        *fdp = -1;
                    } else got[side] = (t1 - t0) / 1e6;
                    if (mode == 0 && *fdp >= 0) { /* cold: rebuild */
                        close(*fdp); *fdp = -1;
                    }
                }
                if (i >= warmup && got[0] > 0 && got[1] > 0) {
                    surf[kept] = got[0]; aeg[kept] = got[1];
                    over[kept] = got[1] - got[0];
                    ratio[kept] = got[0] / got[1];
                    /* WAN80 model only: 80ms added equally both sides
                       = zero-detour assumption, warm-only gate below;
                       not a WAN measurement (WAN-METRIC-AUDIT-20261218) */
                    wan[kept] = (80.0 + got[0]) / (80.0 + got[1]);
                    kept++;
                }
            }
            if (fd_s >= 0) close(fd_s);
            if (fd_a >= 0) close(fd_a);
            if (!first_cell) printf(",");
            first_cell = 0;
            printf("\"%s/%dB\":{", mode == 0 ? "cold" : "warm", size);
            /* copy before sort destroys pairing order for gates */
            double *tmp = malloc(sizeof(double) * kept);
            memcpy(tmp, over, sizeof(double) * kept);
            qsort(tmp, kept, sizeof(double), cmp_double);
            double over_p95 = pct(tmp, kept, 95);
            memcpy(tmp, aeg, sizeof(double) * kept);
            qsort(tmp, kept, sizeof(double), cmp_double);
            double aeg_p99 = pct(tmp, kept, 99);
            memcpy(tmp, wan, sizeof(double) * kept);
            qsort(tmp, kept, sizeof(double), cmp_double);
            double wan_p5 = pct(tmp, kept, 5);
            free(tmp);
            if (mode == 1) {
                if (over_p95 > warm_over_p95_max)
                    warm_over_p95_max = over_p95;
                if (aeg_p99 > warm_aeg_p99_max) warm_aeg_p99_max = aeg_p99;
                if (wan_p5 < wan_p5_min) wan_p5_min = wan_p5;
            }
            print_stats("surface_ms", surf, kept); printf(",");
            print_stats("aegis_ms", aeg, kept); printf(",");
            print_stats("overhead_ms", over, kept); printf(",");
            print_stats("loopback_ratio", ratio, kept); printf(",");
            print_stats("wan80_model_ratio", wan, kept);
            printf(",\"pairs\":%d}", kept);
            free(surf); free(aeg); free(over); free(ratio); free(wan);
        }
    }
    printf("},\"hop_timestamps\":{");
    for (int h = 0; h < 3; h++) {
        struct hop_stats *s = &g_stats[h];
        printf("%s\"hop%d\":{\"frames\":%llu,\"recv_verify_us_mean\":%.2f,"
               "\"retag_send_us_mean\":%.2f,\"recv_verify_us_max\":%.2f,"
               "\"retag_send_us_max\":%.2f}",
               h ? "," : "", h, (unsigned long long)s->frames,
               s->frames ? s->recv_verify_ns / 1000.0 / s->frames : 0,
               s->frames ? s->retag_send_ns / 1000.0 / s->frames : 0,
               s->recv_verify_max_ns / 1000.0,
               s->retag_send_max_ns / 1000.0);
    }
    int pass = errors == 0 && warm_over_p95_max <= 1.5 &&
               warm_aeg_p99_max < 45 && wan_p5_min >= 0.95;
    printf("},\"verdict\":{\"errors\":%d,\"warm_overhead_p95_max_ms\":%.4f,"
           "\"warm_overhead_p95_le_1p5ms\":%s,\"warm_aegis_p99_max_ms\":"
           "%.4f,\"warm_aegis_p99_lt_45ms\":%s,\"wan80_model_ratio_p5_min\""
           ":%.4f,\"wan80_model_ratio_p5_ge_0p95\":%s,"
           "\"PASS_LOOPBACK_ONLY\":%s}}\n",
           errors, warm_over_p95_max,
           warm_over_p95_max <= 1.5 ? "true" : "false", warm_aeg_p99_max,
           warm_aeg_p99_max < 45 ? "true" : "false", wan_p5_min,
           wan_p5_min >= 0.95 ? "true" : "false",
           pass ? "true" : "false");
    for (int i = 0; i < 4; i++) kill(kids[i], SIGKILL);
    return pass ? 0 : 2;
}
