// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// VaultCore.h - Core encryption primitives
// Argon2id key derivation + AES-256-GCM authenticated encryption
// No network, no telemetry, no user profile dependency

#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <vector>
#include <string>
#include <cstdint>

#pragma comment(lib, "bcrypt.lib")

namespace VaultCore {

// Argon2id parameters (stored in vault header for forward compatibility)
struct Argon2Params {
	uint32_t version;      // Argon2 version (0x13 = 1.3)
	uint32_t memoryCost;   // KiB (e.g., 65536 = 64 MiB)
	uint32_t timeCost;     // iterations
	uint32_t parallelism;  // lanes
	uint32_t saltLen;      // bytes
};

// Default Argon2id parameters (OWASP recommended minimums)
inline Argon2Params DefaultArgon2Params() {
	return { 0x13, 65536, 3, 4, 16 };
}

// AES-256-GCM parameters
struct AesGcmParams {
	uint32_t keySize;   // 32 bytes (256 bits)
	uint32_t ivSize;    // 12 bytes (96 bits, standard for GCM)
	uint32_t tagSize;   // 16 bytes (128 bits)
};

inline AesGcmParams DefaultAesGcmParams() {
	return { 32, 12, 16 };
}

// Derive a 256-bit key from a master password using Argon2id
// Returns false on failure
bool DeriveKey(const std::wstring& password,
			   const std::vector<uint8_t>& salt,
			   const Argon2Params& params,
			   std::vector<uint8_t>& outKey);

// Encrypt data with AES-256-GCM
// Returns false on failure
bool EncryptAesGcm(const uint8_t* key, uint32_t keyLen,
				   const uint8_t* iv, uint32_t ivLen,
				   const uint8_t* plaintext, uint32_t plaintextLen,
				   const uint8_t* aad, uint32_t aadLen,
				   std::vector<uint8_t>& outCiphertext,
				   std::vector<uint8_t>& outTag);

// Decrypt data with AES-256-GCM
// Returns false on failure (wrong key or tampered data)
bool DecryptAesGcm(const uint8_t* key, uint32_t keyLen,
				   const uint8_t* iv, uint32_t ivLen,
				   const uint8_t* ciphertext, uint32_t ciphertextLen,
				   const uint8_t* aad, uint32_t aadLen,
				   const uint8_t* tag, uint32_t tagLen,
				   std::vector<uint8_t>& outPlaintext);

// Generate a cryptographically secure random byte array
bool GenerateRandomBytes(std::vector<uint8_t>& outBytes, uint32_t length);

// Securely zero a buffer
void SecureZero(void* ptr, size_t length);

} // namespace VaultCore
