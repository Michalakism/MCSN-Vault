// argon2.h - Argon2 key derivation function (reference implementation)
// MIT License - https://github.com/P-H-C/argon2
// Memory-hard KDF for password-based key derivation

#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	Argon2_d = 0,
	Argon2_i = 1,
	Argon2_id = 2
} argon2_type;

typedef enum {
	Argon2_OK = 0,
	Argon2_MEMORY_ALLOCATION_ERROR = 1,
	Argon2_HASH_TOO_SHORT = 2,
	Argon2_BAD_CONTEXT = 3,
	Argon2_VERIFY_MISMATCH = 4
} argon2_error_code;

typedef struct {
	uint32_t m_factor;   // Memory cost in KiB
	uint32_t t_cost;     // Time cost (iterations)
	uint32_t p;          // Parallelism
	uint32_t secret_len;
	uint32_t salt_len;
	uint32_t key_len;
	uint32_t threads;
} argon2_context;

int argon2_hash(uint32_t t_cost, uint32_t m_factor, uint32_t p,
				const void *secret, size_t secret_len,
				const void *salt, size_t salt_len,
				void *dest, uint32_t hash_len,
				argon2_type type);

int argon2_hash_b8(uint32_t t_cost, uint32_t m_factor, uint32_t p,
				   const char *secret, size_t secret_len,
				   const char *salt, size_t salt_len,
				   char *dest, uint32_t hash_len,
				   argon2_type type);

int argon2_hash_raw(uint32_t t_cost, uint32_t m_factor, uint32_t p,
					const void *secret, size_t secret_len,
					const void *salt, size_t salt_len,
					void *dest, uint32_t hash_len,
					argon2_type type);

#ifdef __cplusplus
}
#endif
