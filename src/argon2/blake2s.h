// blake2s.h - BLAKE2s hash function (part of Argon2 reference implementation)
// MIT License

#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLAKE2S_OUTBYTES 32
#define BLAKE2S_KEYBYTES 32
#define BLAKE2S_BLOCKBYTES 64

typedef struct {
	uint32_t h[8];
	uint32_t t[2];
	uint32_t f[2];
	uint8_t  buf[BLAKE2S_BLOCKBYTES];
	size_t   buflen;
	uint8_t  out[BLAKE2S_OUTBYTES];
} blake2s_state;

int blake2s_init(blake2s_state *state, uint8_t outlen);
int blake2s_update(blake2s_state *state, const void *input, size_t inlen);
int blake2s_final(blake2s_state *state, void *out, size_t outlen);

int blake2s(const void *input, size_t inlen, void *output, size_t outlen);

#ifdef __cplusplus
}
#endif
