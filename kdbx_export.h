// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#pragma once

#include "vault.h"
#include <cstdint>
#include <string>
#include <vector>

// Builds a KDBX v4.1 file in memory containing all entries from `vault`
// matching `entryType` (0=Passwords, 1=Notes, 3=Credit Cards), secured with
// Argon2id key derivation and AES-256-CBC encryption + HMAC-SHA256 integrity.
bool BuildKdbxV41(const Vault& vault,
				  uint8_t entryType,
				  const std::wstring& password,
				  std::vector<uint8_t>& outFile,
				  size_t& outEntryCount,
				  std::wstring& outError);

// Atomically writes a KDBX v4.1 export file to `destPath`.
bool ExportVaultCategoryToKdbx(const Vault& vault,
							   uint8_t entryType,
							   const std::wstring& password,
							   const std::wstring& destPath,
							   size_t& outEntryCount,
							   std::wstring& outError);
