#include "eld.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ── FNV-1a 128-bit hash (fast build-id) ────────────────────────────────── */
/* Returns 16 bytes */
static void fnv1a_128(const u8 *data, size_t len, u8 out[16]) {
    /* FNV-1a over 64 bits, run twice with different seeds for 128 bits */
    static const u64 FNV_PRIME   = 0x100000001b3ULL;
    static const u64 FNV_OFFSET1 = 0xcbf29ce484222325ULL;
    static const u64 FNV_OFFSET2 = 0x84222325cbf29ce4ULL;

    u64 h1 = FNV_OFFSET1;
    u64 h2 = FNV_OFFSET2;
    for (size_t i = 0; i < len; i++) {
        h1 ^= data[i];
        h1 *= FNV_PRIME;
        h2 ^= data[i] ^ (i & 0xff);
        h2 *= FNV_PRIME;
    }

    for (int i = 0; i < 8; i++) { out[i]   = (u8)(h1 >> (i*8)); }
    for (int i = 0; i < 8; i++) { out[8+i] = (u8)(h2 >> (i*8)); }
}

/* ── SHA-1 implementation ────────────────────────────────────────────────── */
/* Minimal self-contained SHA-1 for build-id */

typedef struct {
    u32  h[5];
    u8   buf[64];
    u64  len;
} SHA1Ctx;

#define ROT32(x,n) (((x)<<(n))|((x)>>(32-(n))))

static void sha1_compress(SHA1Ctx *ctx, const u8 *blk) {
    u32 w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((u32)blk[i*4]<<24)|((u32)blk[i*4+1]<<16)|
               ((u32)blk[i*4+2]<<8)|(u32)blk[i*4+3];
    }
    for (int i = 16; i < 80; i++)
        w[i] = ROT32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);

    u32 a=ctx->h[0], b=ctx->h[1], c=ctx->h[2], d=ctx->h[3], e=ctx->h[4];
    for (int i = 0; i < 80; i++) {
        u32 f, k;
        if      (i < 20) { f=(b&c)|(~b&d);            k=0x5a827999; }
        else if (i < 40) { f=b^c^d;                    k=0x6ed9eba1; }
        else if (i < 60) { f=(b&c)|(b&d)|(c&d);        k=0x8f1bbcdc; }
        else             { f=b^c^d;                    k=0xca62c1d6; }
        u32 tmp = ROT32(a,5) + f + e + k + w[i];
        e=d; d=c; c=ROT32(b,30); b=a; a=tmp;
    }
    ctx->h[0]+=a; ctx->h[1]+=b; ctx->h[2]+=c; ctx->h[3]+=d; ctx->h[4]+=e;
}

static void sha1_init(SHA1Ctx *ctx) {
    ctx->h[0]=0x67452301; ctx->h[1]=0xefcdab89;
    ctx->h[2]=0x98badcfe; ctx->h[3]=0x10325476;
    ctx->h[4]=0xc3d2e1f0;
    ctx->len  = 0;
}

static void sha1_update(SHA1Ctx *ctx, const u8 *data, size_t len) {
    size_t idx = (size_t)(ctx->len & 63);
    ctx->len += len;
    while (len > 0) {
        size_t chunk = 64 - idx;
        if (chunk > len) chunk = len;
        memcpy(ctx->buf + idx, data, chunk);
        idx  += chunk;
        data += chunk;
        len  -= chunk;
        if (idx == 64) { sha1_compress(ctx, ctx->buf); idx = 0; }
    }
}

static void sha1_final(SHA1Ctx *ctx, u8 out[20]) {
    u64 bitlen = ctx->len * 8;
    u8 pad = 0x80;
    sha1_update(ctx, &pad, 1);
    while ((ctx->len & 63) != 56) {
        u8 z = 0;
        sha1_update(ctx, &z, 1);
    }
    u8 lb[8];
    for (int i = 7; i >= 0; i--) { lb[i]=(u8)bitlen; bitlen>>=8; }
    sha1_update(ctx, lb, 8);
    for (int i = 0; i < 5; i++) {
        out[i*4]   = (u8)(ctx->h[i]>>24);
        out[i*4+1] = (u8)(ctx->h[i]>>16);
        out[i*4+2] = (u8)(ctx->h[i]>>8);
        out[i*4+3] = (u8)(ctx->h[i]);
    }
}

/* ── MD5 implementation ──────────────────────────────────────────────────── */
/* Minimal MD5 for --build-id=md5 */

typedef struct { u32 s[4]; u8 buf[64]; u64 len; } MD5Ctx;

static const u32 MD5_T[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,
    0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
    0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,
    0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,
    0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
    0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,
    0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,
    0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
    0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const u8 MD5_S[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};
static const u8 MD5_G[64] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    1,6,11,0,5,10,15,4,9,14,3,8,13,2,7,12,
    5,8,11,14,1,4,7,10,13,0,3,6,9,12,15,2,
    0,7,14,5,12,3,10,1,8,15,6,13,4,11,2,9
};

static void md5_compress(MD5Ctx *ctx, const u8 *blk) {
    u32 w[16];
    for (int i=0;i<16;i++) w[i]=(u32)blk[i*4]|((u32)blk[i*4+1]<<8)|
                                  ((u32)blk[i*4+2]<<16)|((u32)blk[i*4+3]<<24);
    u32 a=ctx->s[0],b=ctx->s[1],c=ctx->s[2],d=ctx->s[3];
    for (int i=0;i<64;i++) {
        u32 f;
        if      (i<16) f=(b&c)|(~b&d);
        else if (i<32) f=(d&b)|(~d&c);
        else if (i<48) f=b^c^d;
        else           f=c^(b|~d);
        f += a + MD5_T[i] + w[MD5_G[i]];
        a=d; d=c; c=b; b+=ROT32(f, MD5_S[i]);
    }
    ctx->s[0]+=a; ctx->s[1]+=b; ctx->s[2]+=c; ctx->s[3]+=d;
}

static void md5_init(MD5Ctx *ctx) {
    ctx->s[0]=0x67452301; ctx->s[1]=0xefcdab89;
    ctx->s[2]=0x98badcfe; ctx->s[3]=0x10325476;
    ctx->len=0;
}

static void md5_update(MD5Ctx *ctx, const u8 *data, size_t len) {
    size_t idx = ctx->len & 63;
    ctx->len += len;
    while (len > 0) {
        size_t chunk = 64-idx < len ? 64-idx : len;
        memcpy(ctx->buf+idx, data, chunk);
        idx+=chunk; data+=chunk; len-=chunk;
        if (idx==64) { md5_compress(ctx, ctx->buf); idx=0; }
    }
}

static void md5_final(MD5Ctx *ctx, u8 out[16]) {
    u64 bitlen = ctx->len*8;
    u8 pad=0x80;
    md5_update(ctx,&pad,1);
    while ((ctx->len&63)!=56) { u8 z=0; md5_update(ctx,&z,1); }
    u8 lb[8];
    for (int i=0;i<8;i++) { lb[i]=(u8)bitlen; bitlen>>=8; }
    md5_update(ctx,lb,8);
    for (int i=0;i<4;i++) {
        out[i*4]=(u8)ctx->s[i]; out[i*4+1]=(u8)(ctx->s[i]>>8);
        out[i*4+2]=(u8)(ctx->s[i]>>16); out[i*4+3]=(u8)(ctx->s[i]>>24);
    }
}

/* ── compute_build_id ────────────────────────────────────────────────────── */

void compute_build_id(LD *ld, u8 out[MAX_BUILD_ID], int *out_len) {
    /* gather all output section data for hashing */
    switch (ld->build_id_mode) {

    case BUILDID_SHA1: {
        SHA1Ctx ctx;
        sha1_init(&ctx);
        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld->out[k];
            if (o->data && o->size)
                sha1_update(&ctx, o->data, o->size);
        }
        sha1_final(&ctx, out);
        *out_len = 20;
        break;
    }

    case BUILDID_MD5: {
        MD5Ctx ctx;
        md5_init(&ctx);
        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld->out[k];
            if (o->data && o->size)
                md5_update(&ctx, o->data, o->size);
        }
        md5_final(&ctx, out);
        *out_len = 16;
        break;
    }

    case BUILDID_FAST: {
        /* collect all section data */
        u64 total = 0;
        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld->out[k];
            if (o->data) total += o->size;
        }
        u8 *buf = xmalloc((size_t)(total + 1));
        u64 off = 0;
        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld->out[k];
            if (o->data && o->size) {
                memcpy(buf + off, o->data, o->size);
                off += o->size;
            }
        }
        fnv1a_128(buf, (size_t)off, out);
        free(buf);
        *out_len = 16;
        break;
    }

    case BUILDID_UUID: {
        /* generate random UUID v4 */
        srand((unsigned)time(NULL) ^ (unsigned)(u64)ld);
        for (int i = 0; i < 16; i++) out[i] = (u8)(rand() & 0xff);
        out[6] = (out[6] & 0x0f) | 0x40; /* version 4 */
        out[8] = (out[8] & 0x3f) | 0x80; /* variant bits */
        *out_len = 16;
        break;
    }

    default:
        *out_len = 0;
        break;
    }
}
