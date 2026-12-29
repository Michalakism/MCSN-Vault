// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <memory>
#include <windows.h>

// Backing store for chunked attachments. The ciphertext lives in a private
// temporary file so multi-gigabyte attachments never need to fit in memory.
struct AttachmentStorage
{
	std::wstring tempPath;
	HANDLE lifetimeHandle = INVALID_HANDLE_VALUE;
	uint64_t plainSize = 0;
	uint64_t chunkCount = 0;
	uint32_t chunkSize = 0;
	~AttachmentStorage();
};

struct VaultEntry
{
	std::wstring title;
	uint8_t type = 0; // 0=password, 1=note, 2=file, 3=credit card
	std::wstring username;
	std::wstring password;
	std::wstring url;
	std::wstring note;
	std::wstring category;
	std::wstring fileName;
	std::vector<uint8_t> fileData;   // v1: plaintext; v2-v4: monolithic ciphertext
	std::shared_ptr<AttachmentStorage> fileStorage; // v5+: chunked ciphertext on disk
	uint64_t fileSize = 0;            // plaintext attachment size
	uint8_t fileNonce[12] = {};       // GCM nonce for attachment (v2+)
	uint8_t fileTag[16] = {};         // GCM tag for attachment (v2+)
	uint8_t fileId[16] = {};          // stable AAD for the attachment (v3+)
	bool hasAttachment = false;       // true if fileData is valid
	bool usesDerivedKey = true;       // v8+: encrypted with per-attachment HKDF subkey
	bool favorite = false;
	std::vector<std::wstring> tags;
	// Credit card fields (type 3)
	std::wstring cardNumber;
	std::wstring cardholderName;
	std::wstring cardExpiration;
	std::wstring cardCvv;
	// Timestamps (v9+): Windows FILETIME UTC ticks; 0 = unset/unknown.
	uint64_t createdAt = 0;
	uint64_t modifiedAt = 0;
};

struct FolderTimestamp
{
	std::wstring path;
	uint64_t createdAt = 0;
	uint64_t modifiedAt = 0;
};

struct Vault
{
	std::wstring name;
	std::vector<VaultEntry> entries;
	std::vector<std::wstring> folders;            // file folders (Files tab)
	std::vector<FolderTimestamp> folderTimestamps; // v9+: per-folder timestamps
	std::vector<std::wstring> passwordCategories; // Passwords tab categories
	std::vector<std::wstring> noteCategories;     // Notes tab categories
	std::vector<std::wstring> cardCategories;     // Credit Cards tab categories
	std::vector<std::wstring> tags;

	uint8_t salt[16] = {};
	// OWASP-recommended Argon2id minimums: 64 MiB, 3 passes, 4 lanes.
	// mCost is in KiB, so 65536 = 64 MiB.
	static const uint32_t kMinArgon2TimeCost = 3;
	static const uint32_t kMinArgon2MemoryCost = 65536;
	static const size_t kMinMasterPasswordLength = 12;

	uint32_t tCost = kMinArgon2TimeCost;
	uint32_t mCost = kMinArgon2MemoryCost;
	uint32_t lanes = 4;
	uint32_t threads = 4;
	uint8_t nonce[12] = {};
	uint8_t tag[16] = {};
	uint8_t key[32] = {};
	bool keyLocked = false;
	uint32_t formatVersion = 9;

	bool unlocked = false;
};

// Optional progress reporter for long running operations. `done` and `total`
// are byte counts; `total` may be 0 when the size is not known in advance.
typedef void (*VaultProgressFn)(void* ctx, uint64_t done, uint64_t total);

// When outVault is non-null the freshly created vault is returned unlocked,
// which avoids deriving the Argon2id key a second time.
bool CreateVault(const std::wstring& path, const std::wstring& name, const std::wstring& password,
                 Vault* outVault = nullptr,
                 uint32_t tCost = Vault::kMinArgon2TimeCost,
                 uint32_t mCost = Vault::kMinArgon2MemoryCost,
                 uint32_t lanes = 4);
// Returns true if a candidate master password is too short or trivially weak
// (few unique chars, pure sequential run, or short common weak word pattern).
bool IsWeakMasterPassword(const std::wstring& password);
bool OpenVault(const std::wstring& path, const std::wstring& password, Vault& vault,
               VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
bool SaveVault(const std::wstring& path, Vault& vault,
               VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
bool ChangeVaultMasterPassword(const std::wstring& path, Vault& vault,
                               const std::wstring& currentPassword,
                               const std::wstring& newPassword,
                               std::wstring* outError = nullptr,
                               VaultProgressFn progress = nullptr,
                               void* progressCtx = nullptr);
void LockVault(Vault& vault);
bool DecryptAttachment(const Vault& vault, uint32_t entryIndex, std::vector<uint8_t>& plaintext);
bool DecryptAttachmentToFile(const Vault& vault, uint32_t entryIndex, const std::wstring& destPath,
                             VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
// Writes the decrypted attachment to an already open handle (positioned at 0).
bool DecryptAttachmentToHandle(const Vault& vault, uint32_t entryIndex, HANDLE hOut,
                               VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
// Best-effort VirtualLock of the in-memory vault key so it stays out of the
// pagefile while the vault is unlocked.
void ProtectVaultKey(Vault& vault);
bool EncryptAttachmentFile(const uint8_t* key, const std::wstring& sourcePath,
                           const uint8_t* aad, uint32_t aadLen, VaultEntry& entry,
                           VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
bool EncryptAttachmentFile(const Vault& vault, const std::wstring& sourcePath,
                           const uint8_t* aad, uint32_t aadLen, VaultEntry& entry,
                           VaultProgressFn progress = nullptr, void* progressCtx = nullptr);
// Creates an independent copy of an attachment entry with a fresh random fileId,
// re-encrypted under a newly derived per-attachment HKDF subkey and fresh nonces.
bool CloneAttachmentEntry(const Vault& vault, const VaultEntry& src, VaultEntry& dst);
bool GetAttachmentPlaintextSize(const Vault& vault, uint32_t entryIndex, uint64_t& plainSize);

// Writes `data` atomically via a private temporary file with a protected
// current-user-only DACL, no content indexing, no reparse following, and
// delete-on-close cleanup until flush succeeds.
bool WritePrivateFileAtomic(const std::wstring& destPath, const uint8_t* data, size_t size,
                            std::wstring* outError = nullptr);

std::string WideToUtf8(const std::wstring& wide);
std::wstring Utf8ToWide(const std::string& utf8);
bool GenerateRandomBytes(uint8_t* buf, uint32_t len);
uint64_t CurrentFileTimeUint64();
uint64_t FileTimeToUint64(const FILETIME& ft);
std::wstring FormatVaultTimestamp(uint64_t ftVal);

// Overwrites the file with zeros, flushes, then deletes it. Used for
// decrypted temporary copies so their contents do not linger on disk.
void SecureDeleteFile(const std::wstring& path);
