// blake2s.c - BLAKE2s hash function (part of Argon2 reference implementation)
// MIT License

#include "blake2s.h"
#include <string.h>

/* BLAKE2s parameters */
#define BLAKE2S_SIGMA0  0
#define BLAKE2S_SIGMA1  1
#define BLAKE2S_SIGMA2  2
#define BLAKE2S_SIGMA3  3
#define BLAKE2S_SIGMA4  4
#define BLAKE2S_SIGMA5  5
#define BLAKE2S_SIGMA6  6
#define BLAKE2S_SIGMA7  7
#define BLAKE2S_SIGMA8  8
#define BLAKE2S_SIGMA9  9
#define BLAKE2S_SIGMA10 10
#define BLAKE2S_SIGMA11 11
#define BLAKE2S_SIGMA12 12
#define BLAKE2S_SIGMA13 13
#define BLAKE2S_SIGMA14 14
#define BLAKE2S_SIGMA15 15

#define BLAKE2S_SIGMA16 14
#define BLAKE2S_SIGMA17 10
#define BLAKE2S_SIGMA18  4
#define BLAKE2S_SIGMA19  8
#define BLAKE2S_SIGMA20  9
#define BLAKE2S_SIGMA21 15
#define BLAKE2S_SIGMA22  6
#define BLAKE2S_SIGMA23  1
#define BLAKE2S_SIGMA24 12
#define BLAKE2S_SIGMA25  2
#define BLAKE2S_SIGMA26 13
#define BLAKE2S_SIGMA27  3
#define BLAKE2S_SIGMA28 11
#define BLAKE2S_SIGMA29  5
#define BLAKE2S_SIGMA30  7
#define BLAKE2S_SIGMA31  0

#define G(r, i) \
	do { \
		v[i] = v[i] + v[(i + 4) & 15] + 2 * ((uint32_t)(v[(i + 4) & 15]) >> 16) * ((uint32_t)(v[(i + 4) & 15]) & 0xFFFF); \
		v[(i + 4) & 15] = v[(i + 4) & 15] + v[(i + 8) & 15] + 2 * ((uint32_t)(v[(i + 8) & 15]) >> 16) * ((uint32_t)(v[(i + 8) & 15]) & 0xFFFF); \
		v[(i + 8) & 15] = v[(i + 8) & 15] + v[(i + 12) & 15] + 2 * ((uint32_t)(v[(i + 12) & 15]) >> 16) * ((uint32_t)(v[(i + 12) & 15]) & 0xFFFF); \
		v[(i + 12) & 15] = v[(i + 12) & 15] + v[i] + 2 * ((uint32_t)(v[i] >> 16) * (v[i] & 0xFFFF)); \
	} while(0)

#define B2S_ROUND(r) \
	G(r,  0); G(r,  8); G(r,  4); G(r, 12); \
	G(r,  1); G(r,  9); G(r,  5); G(r, 13); \
	G(r,  2); G(r, 10); G(r,  6); G(r, 14); \
	G(r,  3); G(r, 11); G(r,  7); G(r, 15);

static const uint32_t blake2s_IV[8] = {
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const uint8_t blake2s_sigma[10][16] = {
	{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
	{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 },
	{ 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47 },
	{ 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63 },
	{ 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79 },
	{ 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95 },
	{ 96, 97, 98, 99,100,101,102,103,104,105,106,107,108,109,110,111 },
	{112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127 },
	{128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143 },
	{144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159 }
};

static void blake2s_load_state(blake2s_state *S, const uint8_t *in)
{
	size_t i;
	for (i = 0; i < BLAKE2S_BLOCKBYTES; i++) {
		S->buf[i] = in[i];
	}
	S->buflen = BLAKE2S_BLOCKBYTES;
}

static void blake2s_store_state(blake2s_state *S, uint8_t *out)
{
	size_t i;
	for (i = 0; i < BLAKE2S_BLOCKBYTES; i++) {
		out[i] = S->buf[i];
	}
}

static void blake2s_compress(blake2s_state *S, const uint8_t *in)
{
	uint32_t v[16];
	uint32_t m[16];
	int i;

	/* Initialize working variables */
	for (i = 0; i < 8; i++) {
		v[i] = S->h[i];
	}
	v[8]  = blake2s_IV[0];
	v[9]  = blake2s_IV[1];
	v[10] = blake2s_IV[2];
	v[11] = blake2s_IV[3];
	v[12] = blake2s_IV[4] ^ (uint32_t)(S->t[0]);
	v[13] = blake2s_IV[5] ^ (uint32_t)(S->t[1]);
	v[14] = blake2s_IV[6];
	v[15] = blake2s_IV[7];

	/* Load message words */
	for (i = 0; i < 16; i++) {
		m[i] = (uint32_t)in[i * 4] |
			   ((uint32_t)in[i * 4 + 1] << 8) |
			   ((uint32_t)in[i * 4 + 2] << 16) |
			   ((uint32_t)in[i * 4 + 3] << 24);
	}

	/* 10 rounds of compression */
	B2S_ROUND(0);
	B2S_ROUND(1);
	B2S_ROUND(2);
	B2S_ROUND(3);
	B2S_ROUND(4);
	B2S_ROUND(5);
	B2S_ROUND(6);
	B2S_ROUND(7);
	B2S_ROUND(8);
	B2S_ROUND(9);

	/* Update state */
	for (i = 0; i < 8; i++) {
		S->h[i] ^= v[i] ^ v[i + 8];
	}
}

static void blake2s_increment_counter(blake2s_state *S, uint64_t inc)
{
	S->t[0] += (uint32_t)(inc & 0xFFFFFFFF);
	S->t[1] += (uint32_t)(inc >> 32);
}

static void blake2s_set_final(blake2s_state *S)
{
	S->f[0] = 0xFULL;
}

int blake2s_init(blake2s_state *state, uint8_t outlen)
{
	if (!state || !outlen) return -1;

	memset(state, 0, sizeof(blake2s_state));
	for (int i = 0; i < 8; i++) {
		state->h[i] = blake2s_IV[i];
	}
	state->buflen = 0;
	state->out[0] = outlen;
	return 0;
}

int blake2s_update(blake2s_state *state, const void *input, size_t inlen)
{
	if (!state || (!input && inlen > 0)) return -1;

	const uint8_t *in = (const uint8_t *)input;

	while (inlen > 0) {
		if (state->buflen == BLAKE2S_BLOCKBYTES) {
			blake2s_compress(state, state->buf);
			state->buflen = 0;
		}
		size_t fill = BLAKE2S_BLOCKBYTES - state->buflen;
		if (fill > inlen) fill = inlen;
		memcpy(&state->buf[state->buflen], in, fill);
		state->buflen += fill;
		in += fill;
		inlen -= fill;
	}
	return 0;
}

int blake2s_final(blake2s_state *state, void *out, size_t outlen)
{
	if (!state || !out || !outlen) return -1;

	uint8_t *outbuf = (uint8_t *)out;

	/* Process remaining bytes */
	while (state->buflen < BLAKE2S_BLOCKBYTES) {
		state->buf[state->buflen++] = 0;
	}

	/* Set final flag */
	blake2s_set_final(state);

	/* Compress final block */
	blake2s_compress(state, state->buf);

	/* Output */
	for (size_t i = 0; i < outlen; i++) {
		outbuf[i] = (uint8_t)(state->h[i / 4] >> ((i % 4) * 8));
	}
	return 0;
}

int blake2s(const void *input, size_t inlen, void *output, size_t outlen)
{
	blake2s_state state;
	if (blake2s_init(&state, (uint8_t)outlen) != 0) return -1;
	if (blake2s_update(&state, input, inlen) != 0) return -1;
	if (blake2s_final(&state, output, outlen) != 0) return -1;
	return 0;
}
