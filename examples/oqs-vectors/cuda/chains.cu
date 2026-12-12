// Each thread computes one complete LM-OTS chain (RFC 8554, n = 32, w = 8).
typedef unsigned int uint32;

// SHA-256 round constants from FIPS 180-4, section 4.2.2.
__device__ __constant__ uint32 ROUND_CONSTANTS[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

__device__ __forceinline__ uint32 rotate_right(uint32 value, int bits) {
    return __funnelshift_r(value, value, bits);
}

__device__ __forceinline__ void hash_step(
    const uint32 *id, uint32 leaf, uint32 chain, uint32 step, uint32 value[8]
) {
    // I || u32(q) || u16(i) || u8(j) || value is exactly 55 bytes. Adding
    // the marker and the 64-bit big-endian bit count fills one 64-byte block.
    uint32 words[16];
    #pragma unroll
    for (int k = 0; k < 4; ++k) {
        words[k] = id[k];
    }
    words[4] = leaf;
    words[5] = (chain << 16) | (step << 8) | (value[0] >> 24);
    #pragma unroll
    for (int k = 0; k < 7; ++k) {
        words[6 + k] = (value[k] << 8) | (value[k + 1] >> 24);
    }
    words[13] = (value[7] << 8) | 0x80;
    words[14] = 0;
    words[15] = 55 * 8;

    uint32 a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
    uint32 e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
    #pragma unroll 64
    for (int t = 0; t < 64; ++t) {
        if (t >= 16) {
            uint32 x = words[(t + 1) & 15], y = words[(t + 14) & 15];
            uint32 s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
            uint32 s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);
            words[t & 15] += s0 + words[(t + 9) & 15] + s1;
        }
        uint32 sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32 choose = g ^ (e & (f ^ g));
        uint32 temp1 = h + sum1 + choose + ROUND_CONSTANTS[t] + words[t & 15];
        uint32 sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32 majority = (a & b) ^ (c & (a ^ b));
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + sum0 + majority;
    }
    value[0] = a + 0x6a09e667;
    value[1] = b + 0xbb67ae85;
    value[2] = c + 0x3c6ef372;
    value[3] = d + 0xa54ff53a;
    value[4] = e + 0x510e527f;
    value[5] = f + 0x9b05688c;
    value[6] = g + 0x1f83d9ab;
    value[7] = h + 0x5be0cd19;
}

extern "C" __global__ void end_points(
    const uint32 *id_and_seed, uint32 start_leaf, uint32 leaf_count, unsigned char *out
) {
    const uint32 index = blockIdx.x * blockDim.x + threadIdx.x;
    if (index >= 34 * leaf_count) return;
    const uint32 leaf = start_leaf + index / 34;
    const uint32 chain = index % 34;
    uint32 value[8];
    #pragma unroll
    for (int k = 0; k < 8; ++k) {
        value[k] = id_and_seed[4 + k];
    }
    // RFC 8554 Appendix A derives x_q[i] with the 0xff separator.
    hash_step(id_and_seed, leaf, chain, 0xff, value);
    #pragma unroll 1
    for (uint32 step = 0; step < 255; ++step) {
        hash_step(id_and_seed, leaf, chain, step, value);
    }
    #pragma unroll
    for (int k = 0; k < 8; ++k) {
        unsigned char *word = out + index * 32 + 4 * k;
        word[0] = value[k] >> 24;
        word[1] = value[k] >> 16;
        word[2] = value[k] >> 8;
        word[3] = value[k];
    }
}
