/* Native PIR subset-XOR answer (opt-in, 2026-12-15).
 * Same queries/answers/model as pir_two_server.py: for each block of
 * b records, XOR the precomputed subset row selected by the b mask
 * bits of that block. No protocol, privacy or ZK change. Compiled
 * locally by precompute_native_blocks(); never downloaded. */
#include <stdint.h>
#include <string.h>

void aegis_pir_build_subsets(const uint64_t *db, uint64_t *table,
                             int blocks, int b, int words, int n) {
    int subs = 1 << b;
    for (int blk = 0; blk < blocks; blk++) {
        uint64_t *t = table + (size_t)blk * subs * words;
        memset(t, 0, (size_t)subs * words * 8);
        for (int m = 1; m < subs; m++) {
            int low = m & -m, bit = __builtin_ctz((unsigned)low);
            uint64_t *dst = t + (size_t)m * words;
            const uint64_t *src = t + (size_t)(m ^ low) * words;
            int idx = blk * b + bit;
            if (idx < n) {
                const uint64_t *r = db + (size_t)idx * words;
                for (int w = 0; w < words; w++) dst[w] = src[w] ^ r[w];
            } else {
                memcpy(dst, src, (size_t)words * 8);
            }
        }
    }
}

/* mask must have >=8 readable padding bytes past its logical end:
 * the bit reader may load bytes covering selectors past item_count. */
void aegis_pir_answer_subset(const uint64_t *table, const uint8_t *mask,
                             uint64_t *out, int blocks, int b, int words) {
    memset(out, 0, (size_t)words * 8);
    int subs = 1 << b;
    /* Selectors first (blocks <= MAX_RECORDS/2 = 8192), so rows can
     * be prefetched 16 blocks ahead; with a hugepage-backed table
     * this measured 0.155ms vs 0.217ms plain at N=10,000x1KiB. */
    uint8_t sel[8192];
    uint64_t acc = 0;
    int bits = 0;
    size_t pos = 0;
    for (int blk = 0; blk < blocks; blk++) {
        while (bits < b) { acc |= (uint64_t)mask[pos++] << bits; bits += 8; }
        sel[blk] = (uint8_t)(acc & (uint64_t)(subs - 1));
        acc >>= b; bits -= b;
    }
    for (int blk = 0; blk < blocks; blk++) {
        if (blk + 16 < blocks)
            __builtin_prefetch(
                table + ((size_t)(blk + 16) * subs + sel[blk + 16]) * words,
                0, 0);
        const uint64_t *r = table + ((size_t)blk * subs + sel[blk]) * words;
        for (int w = 0; w < words; w++) out[w] ^= r[w];
    }
}
