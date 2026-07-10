#include <stdint.h>
#include <stdbool.h>

static const uint32_t k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t ror(uint32_t x, int y) {
    return (x >> y) | (x << (32 - y));
}

static inline void round_func(
    uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d,
    uint32_t *e, uint32_t *f, uint32_t *g, uint32_t *h,
    uint32_t data[16], uint32_t k_val){
    uint32_t w0 = data[0];
    uint32_t w1 = data[1];
    uint32_t w9 = data[9];
    uint32_t w14 = data[14];

    uint32_t s0 = ror(w1, 7) ^ ror(w1, 18) ^ (w1 >> 3);
    uint32_t s1 = ror(w14, 17) ^ ror(w14, 19) ^ (w14 >> 10);
    uint32_t w16 = w0 + s0 + s1 + w9;

    for (int i = 0; i < 15; i++) {
        data[i] = data[i + 1];
    }
    data[15] = w16;

    uint32_t e0 = ror(*a, 2) ^ ror(*a, 13) ^ ror(*a, 22);
    uint32_t maj = (*a & *b) ^ (*a & *c) ^ (*b & *c);
    uint32_t t2 = e0 + maj;
    uint32_t e1 = ror(*e, 6) ^ ror(*e, 11) ^ ror(*e, 25);
    uint32_t ch = (*e & *f) ^ ((~*e) & *g);
    uint32_t t1 = *h + e1 + ch + k_val + w0;

    *h = *g;
    *g = *f;
    *f = *e;
    *e = *d + t1;
    *d = *c;
    *c = *b;
    *b = *a;
    *a = t1 + t2;
}

static inline void hash(uint32_t state[8], uint32_t data[16], uint32_t hash_out[8]){
    uint32_t a = state[7];
    uint32_t b = state[6];
    uint32_t c = state[5];
    uint32_t d = state[4];
    uint32_t e = state[3];
    uint32_t f = state[2];
    uint32_t g = state[1];
    uint32_t h = state[0];
    for (int i = 0; i < 64; i++) {
        round_func(&a, &b, &c, &d, &e, &f, &g, &h, data, k[i]);
    }
    hash_out[0] = a + state[7];
    hash_out[1] = b + state[6];
    hash_out[2] = c + state[5];
    hash_out[3] = d + state[4];
    hash_out[4] = e + state[3];
    hash_out[5] = f + state[2];
    hash_out[6] = g + state[1];
    hash_out[7] = h + state[0];
}

static inline bool sha256d(uint32_t mid_state[8], uint32_t residual_data[3], uint32_t nonce, uint32_t target[8]) {
    uint32_t block[16];
    uint32_t block2[16];
    uint32_t hash_out[8];
    //reversed
    uint32_t state_init[8] = {0x5be0cd19,0x1f83d9ab,0x9b05688c,0x510e527f,0xa54ff53a,0x3c6ef372,0xbb67ae85,0x6a09e667};
    //{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint32_t word;
    uint32_t reversed_word;
    int i;
    block[0] = residual_data[0];
    block[1] = residual_data[1];
    block[2] = residual_data[2];
    block[3] = ((nonce & 0xFF) << 24) |
               ((nonce & 0xFF00) << 8) |
               ((nonce & 0xFF0000) >> 8) |
               ((nonce >> 24) & 0xFF);
    block[4] = 0x80000000;
    for (i = 5; i < 15; i++) {
        block[i] = 0;
    }
    block[15] = 0x00000280; // 128 bits
    hash(mid_state, block, block2);
    block2[8] = 0x80000000;
    for (int i = 9; i < 14; i++) {
        block2[i] = 0;
    }
    block2[14] = 0;
    block2[15] = 0x100;
    hash(state_init, block2, hash_out);
    // Compare against target (most significant word first)
    for (int i = 0; i < 8; i++) {
        // word i in reversed order comes from hash_out[7-i] with bytes reversed
        word = hash_out[7 - i];
        reversed_word = ((word >> 24) & 0xFF) |
                        ((word >> 8) & 0xFF00) |
                        ((word << 8) & 0xFF0000) |
                        ((word << 24) & 0xFF000000);
        if (reversed_word < target[i]) return true;
        if (reversed_word > target[i]) return false;
    }
    return false;  // Equal - not a valid share
}

void sha256_hasher(
    uint32_t mid_state_reg[8],
    uint32_t residual_data_reg[3],
    uint32_t target_reg[8],
    uint32_t &ctl_status,
    uint32_t &ctl_nonce,
    volatile uint32_t &ctl_stop
) {
    #pragma HLS INTERFACE s_axilite port=mid_state_reg   bundle=control offset=0x400
    #pragma HLS INTERFACE s_axilite port=residual_data_reg bundle=control offset=0x800
    #pragma HLS INTERFACE s_axilite port=target_reg      bundle=control offset=0xC00
    #pragma HLS INTERFACE s_axilite port=ctl_status      bundle=control offset=0x8
    #pragma HLS INTERFACE s_axilite port=ctl_nonce       bundle=control offset=0xC
    #pragma HLS INTERFACE s_axilite port=ctl_stop        bundle=control offset=0x10
    #pragma HLS INTERFACE s_axilite port=return          bundle=control

    static uint64_t current_nonce = 0;
    static bool is_hashing = false;
    static bool found = false;
    static uint32_t stored_mid_state[8];
    static uint32_t stored_residual_data[3];
    static uint32_t stored_target[8];

    if (!is_hashing) {
        for (int i = 0; i < 8; i++) {
            stored_mid_state[7-i] = mid_state_reg[i];
            stored_target[7-i] = target_reg[i];
        }
        for (int i = 0; i < 3; i++) {
            stored_residual_data[i] = residual_data_reg[i];
        }
        is_hashing = true;
        ctl_status = 0;
    }
    
    if (is_hashing && !found) {
        for (; current_nonce <= 0xFFFFFFFF && !found; current_nonce++) {
            if (ctl_stop == 1) {
                ctl_nonce = (uint32_t)current_nonce;
                ctl_status = 3;
                break;
            }
            found = sha256d(
                stored_mid_state,
                stored_residual_data,
                (uint32_t)current_nonce,
                stored_target
            );
            if (found) {
                ctl_nonce = (uint32_t)current_nonce;
                ctl_status = 1;
            }
        }
        if (current_nonce > 0xFFFFFFFF && !found) {
            ctl_nonce = 0xFFFFFFFF;
            ctl_status = 2;
        }
        is_hashing = false;
        current_nonce = 0;
        found = false;
    }
    return;
}