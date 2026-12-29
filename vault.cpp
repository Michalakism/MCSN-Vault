// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#include "vault.h"
#include "framework.h"
#include "argon2.h"

#include <bcrypt.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <fstream>
#include <cstring>
#include <cstdio>
#include <vector>
#include <string>
#include <algorithm>
#include <memory>
#include <array>
#include <set>
#include <limits>
#include <cwctype>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

static const uint8_t kVaultMagic[8] = { 'M', 'C', 'S', 'N', 'V', '1', 0, 0 };
static const uint32_t kVaultFormatVersion = 9;
static const uint32_t kAesKeySize = 32;
static const uint32_t kGcmNonceSize = 12;
static const uint32_t kGcmTagSize = 16;
static const uint32_t kArgon2SaltSize = 16;
static const uint32_t kVaultHeaderSize = 80;
static const uint32_t kAttachmentChunkSize = 4 * 1024 * 1024;
static const uint32_t kMinAttachmentChunkSize = 1;
static const uint32_t kMaxAttachmentChunkSize = 64 * 1024 * 1024;
static const uint32_t kChunkRecordHeaderSize = kGcmNonceSize + kGcmTagSize + 4;
static const uint32_t kStreamBufferSize = 64 * 1024;
// Upper bound on the encrypted metadata payload allocated before authentication.
static const uint64_t kMaxMetadataPayloadSize = 256ULL * 1024 * 1024;
// Encrypted metadata payloads are padded to this multiple so the on-disk
// payload size does not reveal the exact size of the serialized metadata.
static const uint32_t kMetadataPadBlock = 4096;

// Best-effort VirtualLock to keep secret buffers out of the Windows pagefile
// while active. Note: VirtualLock does NOT prevent RAM from being captured by
// hibernation (hiberfil.sys), crash dumps, or privileged memory readers.
static bool LockSecret(void* p, size_t n)
{
	if (!p || !n) return false;
	if (VirtualLock(p, n))
		return true;
	if (GetLastError() != ERROR_WORKING_SET_QUOTA)
		return false;

	static constexpr size_t kMaxAutoMinWorkingSet = 128ULL * 1024 * 1024;
	SIZE_T minWs = 0, maxWs = 0;
	if (!GetProcessWorkingSetSize(GetCurrentProcess(), &minWs, &maxWs))
		return false;
	size_t targetMin = minWs + n + (2ULL * 1024 * 1024);
	if (targetMin > kMaxAutoMinWorkingSet)
		targetMin = kMaxAutoMinWorkingSet;
	if (targetMin <= minWs)
		return false;
	size_t targetMax = (maxWs < targetMin + (16ULL * 1024 * 1024))
		? (targetMin + (16ULL * 1024 * 1024))
		: maxWs;
	if (!SetProcessWorkingSetSize(GetCurrentProcess(), targetMin, targetMax))
		return false;
	return VirtualLock(p, n) != 0;
}

static void UnlockSecret(void* p, size_t n)
{
	if (p && n) VirtualUnlock(p, n);
}

struct MemLock
{
	void* ptr;
	size_t size;
	bool locked;
	MemLock(void* p, size_t n) : ptr(p), size(n), locked(LockSecret(p, n)) {}
	~MemLock()
	{
		if (locked && ptr && size)
			UnlockSecret(ptr, size);
	}
};

struct VecGuard
{
	std::vector<uint8_t>& buf;
	explicit VecGuard(std::vector<uint8_t>& b) : buf(b) {}
	~VecGuard()
	{
		if (!buf.empty())
			SecureZeroMemory(buf.data(), buf.size());
		buf.clear();
		buf.shrink_to_fit();
	}
};

struct StringGuard
{
	std::string& s;
	explicit StringGuard(std::string& str) : s(str) {}
	~StringGuard()
	{
		if (!s.empty())
			SecureZeroMemory(&s[0], s.size());
		s.clear();
		s.shrink_to_fit();
	}
};

struct WStringGuard
{
	std::wstring& s;
	explicit WStringGuard(std::wstring& str) : s(str) {}
	~WStringGuard()
	{
		if (!s.empty())
			SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
		s.clear();
		s.shrink_to_fit();
	}
};

struct HandleGuard
{
	HANDLE h;
	explicit HandleGuard(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
	~HandleGuard()
	{
		if (h != INVALID_HANDLE_VALUE && h != nullptr)
			CloseHandle(h);
	}
	void Reset(HANDLE handle = INVALID_HANDLE_VALUE)
	{
		if (h != INVALID_HANDLE_VALUE && h != nullptr)
			CloseHandle(h);
		h = handle;
	}
	HANDLE Release()
	{
		HANDLE out = h;
		h = INVALID_HANDLE_VALUE;
		return out;
	}
	operator HANDLE() const { return h; }
};

static bool IsRegularNonReparseHandle(HANDLE h)
{
	if (h == INVALID_HANDLE_VALUE || h == nullptr) return false;
	if (GetFileType(h) != FILE_TYPE_DISK) return false;
	BY_HANDLE_FILE_INFORMATION fi = {};
	if (!GetFileInformationByHandle(h, &fi)) return false;
	return (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0;
}

// Directory record for one attachment. In format v7 this lives inside the
// encrypted metadata payload instead of the plaintext file trailer.
struct AttachmentDirEntry
{
	uint32_t entryIndex = 0;
	uint8_t nonce[kGcmNonceSize] = {};
	uint8_t tag[kGcmTagSize] = {};
	bool chunked = false;
	uint64_t chunkCount = 0;
	uint32_t chunkSize = 0;
	uint64_t plainSize = 0;
};

// Sane bounds for Argon2id parameters read from an untrusted vault header.
// The lower bounds come from Vault::kMinArgon2* so a crafted file cannot
// downgrade a vault to cheap parameters, and the upper bounds prevent DoS.
static const uint32_t kMinArgon2TimeCost = Vault::kMinArgon2TimeCost;
static const uint32_t kMaxArgon2TimeCost = 100;
static const uint32_t kMinArgon2MemoryCost = Vault::kMinArgon2MemoryCost; // KiB (64 MiB)
static const uint32_t kMaxArgon2MemoryCost = 1048576;   // 1 GiB
static const uint32_t kMinArgon2Lanes = 1;
static const uint32_t kMaxArgon2Lanes = 64;
static const uint32_t kMinArgon2Threads = 1;
static const uint32_t kMaxArgon2Threads = 64;

// Supported vault format versions. Legacy v1-v6 formats (plaintext trailer
// metadata, missing per-entry binding, or weaker framing) are rejected; v7-v8
// vaults remain accepted solely for seamless upgrade to v9 on save.
static const uint32_t kMinSupportedFormatVersion = 7;

// Upper bounds on deserialized metadata counts so a crafted (even
// authenticated) payload cannot force huge allocations or long loops.
static const uint32_t kMaxVaultEntries = 100000;
static const uint32_t kMaxTagsPerEntry = 256;
static const uint32_t kMaxVaultFolders = 10000;
static const uint32_t kMaxVaultTags = 10000;
static const uint32_t kMaxVaultCategories = 10000;
static const uint32_t kMaxVaultAttachments = kMaxVaultEntries;

//
//  Utility
//

std::string WideToUtf8(const std::wstring& wide)
{
	if (wide.empty()) return std::string();
	int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), nullptr, 0, nullptr, nullptr);
	std::string result(len, 0);
	WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), &result[0], len, nullptr, nullptr);
	return result;
}

std::wstring Utf8ToWide(const std::string& utf8)
{
	if (utf8.empty()) return std::wstring();
	int len = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), (int)utf8.size(), nullptr, 0);
	std::wstring result(len, 0);
	MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), (int)utf8.size(), &result[0], len);
	return result;
}

bool GenerateRandomBytes(uint8_t* buf, uint32_t len)
{
	if (!buf || len == 0) return false;
	// The system-preferred RNG needs no algorithm provider handle. Passing an
	// RSA provider handle here fails with STATUS_INVALID_HANDLE.
	return BCryptGenRandom(nullptr, (PUCHAR)buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

uint64_t FileTimeToUint64(const FILETIME& ft)
{
	return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

uint64_t CurrentFileTimeUint64()
{
	FILETIME ft = {};
	GetSystemTimeAsFileTime(&ft);
	return FileTimeToUint64(ft);
}

std::wstring FormatVaultTimestamp(uint64_t ftVal)
{
	if (ftVal == 0) return std::wstring();
	FILETIME ftUtc = {};
	ftUtc.dwLowDateTime = (DWORD)(ftVal & 0xFFFFFFFFULL);
	ftUtc.dwHighDateTime = (DWORD)(ftVal >> 32);
	FILETIME ftLocal = {};
	SYSTEMTIME st = {};
	if (!FileTimeToLocalFileTime(&ftUtc, &ftLocal) ||
		!FileTimeToSystemTime(&ftLocal, &st))
		return std::wstring();
	wchar_t buf[64] = {};
	swprintf_s(buf, L"%04u-%02u-%02u %02u:%02u:%02u",
			   st.wYear, st.wMonth, st.wDay,
			   st.wHour, st.wMinute, st.wSecond);
	return buf;
}

// Overwrites a file with zeros before deleting it so decrypted temporary
// copies do not linger in unallocated disk space.
void SecureDeleteFile(const std::wstring& path)
{
	if (path.empty()) return;
	HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
						   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
	if (h != INVALID_HANDLE_VALUE)
	{
		if (!IsRegularNonReparseHandle(h))
		{
			CloseHandle(h);
			return;
		}
		LARGE_INTEGER size;
		if (GetFileSizeEx(h, &size) && size.QuadPart > 0)
		{
			static const char zeros[65536] = {};
			uint64_t remaining = (uint64_t)size.QuadPart;
			while (remaining > 0)
			{
				DWORD toWrite = (DWORD)std::min<uint64_t>(sizeof(zeros), remaining);
				DWORD written = 0;
				if (!WriteFile(h, zeros, toWrite, &written, nullptr) || written != toWrite)
					break;
				remaining -= toWrite;
			}
			FlushFileBuffers(h);
		}
		CloseHandle(h);
	}
	else
	{
		DWORD attrs = GetFileAttributesW(path.c_str());
		if (attrs != INVALID_FILE_ATTRIBUTES &&
			(attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
			return;
	}
	DeleteFileW(path.c_str());
}

//
//  Key derivation (Argon2id)
//

// Normalize the master password to Unicode NFKC before encoding so that
// canonically equivalent input (composed vs decomposed) derives the same key.
static std::wstring NormalizePassword(const std::wstring& password)
{
	if (password.empty()) return password;

	int len = NormalizeString(NormalizationKC, password.c_str(), (int)password.size(), nullptr, 0);
	if (len <= 0) return password;

	std::wstring normalized((size_t)len, L'\0');
	int written = NormalizeString(NormalizationKC, password.c_str(), (int)password.size(),
								  &normalized[0], len);
	if (written <= 0)
	{
		if (!normalized.empty())
			SecureZeroMemory(&normalized[0], normalized.size() * sizeof(wchar_t));
		normalized.clear();
		normalized.shrink_to_fit();
		return password;
	}
	normalized.resize((size_t)written);
	return normalized;
}

static bool DeriveKey(const std::wstring& password, const uint8_t salt[16],
					  uint32_t tCost, uint32_t mCost, uint32_t lanes, uint32_t threads,
					  uint8_t key[32])
{
	if (tCost < kMinArgon2TimeCost || tCost > kMaxArgon2TimeCost ||
		mCost < kMinArgon2MemoryCost || mCost > kMaxArgon2MemoryCost ||
		lanes < kMinArgon2Lanes || lanes > kMaxArgon2Lanes ||
		threads < kMinArgon2Threads || threads > kMaxArgon2Threads ||
		mCost < 8 * lanes)
	{
		return false;
	}
	std::wstring normalized = NormalizePassword(password);
	WStringGuard normalizedGuard(normalized);
	MemLock normalizedLock(normalized.empty() ? nullptr : &normalized[0],
						   normalized.size() * sizeof(wchar_t));
	std::string pass = WideToUtf8(normalized);
	StringGuard passGuard(pass);
	MemLock passLock(pass.empty() ? nullptr : &pass[0], pass.size());
	if (!normalized.empty())
		SecureZeroMemory(&normalized[0], normalized.size() * sizeof(wchar_t));
	normalized.clear();
	normalized.shrink_to_fit();

	if (pass.size() > ARGON2_MAX_PWD_LENGTH || pass.size() > (size_t)UINT32_MAX)
		return false;

	argon2_context context = {};
	context.out = key;
	context.outlen = 32;
	context.pwd = pass.empty() ? nullptr : (uint8_t*)pass.data();
	context.pwdlen = (uint32_t)pass.size();
	context.salt = (uint8_t*)salt;
	context.saltlen = kArgon2SaltSize;
	context.t_cost = tCost;
	context.m_cost = mCost;
	context.lanes = lanes;
	context.threads = threads;
	context.flags = ARGON2_DEFAULT_FLAGS;
	context.version = ARGON2_VERSION_13;

	int rc = argon2_ctx(&context, Argon2_id);
	if (rc != ARGON2_OK)
		SecureZeroMemory(key, 32);
	return rc == ARGON2_OK;
}

//
//  HKDF-SHA256 (RFC 5869) subkey derivation
//

struct KeyGuard
{
	uint8_t* ptr;
	size_t len;
	KeyGuard(uint8_t* p, size_t n) : ptr(p), len(n) {}
	~KeyGuard() { if (ptr && len) SecureZeroMemory(ptr, len); }
};

static bool HmacSha256(const uint8_t* key, size_t keyLen,
					   const uint8_t* data, size_t dataLen,
					   uint8_t out[32])
{
	if (keyLen > (size_t)ULONG_MAX || dataLen > (size_t)ULONG_MAX)
		return false;

	BCRYPT_ALG_HANDLE hAlg = nullptr;
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
													nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
		return false;

	BCRYPT_HASH_HANDLE hHash = nullptr;
	bool ok = false;
	if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0,
										(PUCHAR)key, (ULONG)keyLen, 0)))
	{
		if ((dataLen == 0 || BCRYPT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, (ULONG)dataLen, 0))) &&
			BCRYPT_SUCCESS(BCryptFinishHash(hHash, out, 32, 0)))
		{
			ok = true;
		}
		BCryptDestroyHash(hHash);
	}
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return ok;
}

static bool HkdfSha256(const uint8_t* ikm, size_t ikmLen,
					   const uint8_t* salt, size_t saltLen,
					   const uint8_t* info, size_t infoLen,
					   uint8_t* okm, size_t okmLen)
{
	if (okmLen == 0 || okmLen > 255 * 32)
		return false;

	uint8_t zeroSalt[32] = {};
	const uint8_t* effectiveSalt = (salt && saltLen > 0) ? salt : zeroSalt;
	size_t effectiveSaltLen = (salt && saltLen > 0) ? saltLen : sizeof(zeroSalt);

	uint8_t prk[32] = {};
	KeyGuard prkGuard(prk, sizeof(prk));
	if (!HmacSha256(effectiveSalt, effectiveSaltLen, ikm, ikmLen, prk))
		return false;

	uint8_t prev[32] = {};
	KeyGuard prevGuard(prev, sizeof(prev));
	size_t prevLen = 0;
	size_t offset = 0;
	uint8_t counter = 1;

	std::vector<uint8_t> expandInput;
	VecGuard expandGuard(expandInput);
	expandInput.reserve(32 + infoLen + 1);

	while (offset < okmLen)
	{
		if (!expandInput.empty())
			SecureZeroMemory(expandInput.data(), expandInput.size());
		expandInput.clear();
		if (prevLen > 0)
			expandInput.insert(expandInput.end(), prev, prev + prevLen);
		if (info && infoLen > 0)
			expandInput.insert(expandInput.end(), info, info + infoLen);
		expandInput.push_back(counter);

		uint8_t block[32] = {};
		KeyGuard blockGuard(block, sizeof(block));
		if (!HmacSha256(prk, sizeof(prk), expandInput.data(), expandInput.size(), block))
			return false;

		size_t toCopy = std::min<size_t>(32, okmLen - offset);
		memcpy(okm + offset, block, toCopy);
		memcpy(prev, block, 32);
		prevLen = 32;
		offset += toCopy;
		counter++;
	}
	return true;
}

static bool DeriveMetadataKey(const uint8_t masterKey[32],
							  const uint8_t salt[16],
							  const uint8_t nonce[12],
							  uint8_t outKey[32])
{
	static const uint8_t kInfo[] = "MCSNV1-META-v8";
	uint8_t hkdfSalt[kArgon2SaltSize + kGcmNonceSize];
	memcpy(hkdfSalt, salt, kArgon2SaltSize);
	memcpy(hkdfSalt + kArgon2SaltSize, nonce, kGcmNonceSize);
	return HkdfSha256(masterKey, 32, hkdfSalt, sizeof(hkdfSalt),
					  kInfo, sizeof(kInfo) - 1, outKey, 32);
}

static bool DeriveAttachmentKey(const uint8_t masterKey[32],
								const uint8_t salt[16],
								const uint8_t fileId[16],
								uint8_t outKey[32])
{
	static const uint8_t kPrefix[] = "MCSNV1-FILE-v8";
	uint8_t info[(sizeof(kPrefix) - 1) + 16];
	memcpy(info, kPrefix, sizeof(kPrefix) - 1);
	memcpy(info + (sizeof(kPrefix) - 1), fileId, 16);
	return HkdfSha256(masterKey, 32, salt, kArgon2SaltSize,
					  info, sizeof(info), outKey, 32);
}

//
//  AES-256-GCM
//

static bool GcmEncrypt(const uint8_t key[32], const uint8_t nonce[12],
					   const uint8_t* aad, uint32_t aadLen,
					   const uint8_t* plaintext, uint64_t ptLen,
					   uint8_t* ciphertext, uint8_t tag[16])
{
	if (ptLen > (uint64_t)ULONG_MAX)
		return false;

	BCRYPT_ALG_HANDLE hAlg = nullptr;
	BCRYPT_KEY_HANDLE hKey = nullptr;
	NTSTATUS st;

	st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
	if (st != 0) return false;

	st = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
						   (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
						   sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
	if (st != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

	st = BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
									(PUCHAR)key, kAesKeySize, 0);
	if (st != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
	RtlZeroMemory(&info, sizeof(info));
	info.cbSize = sizeof(info);
	info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
	info.pbNonce = (PUCHAR)nonce;
	info.cbNonce = kGcmNonceSize;
	info.pbAuthData = (PUCHAR)aad;
	info.cbAuthData = aadLen;
	info.pbTag = (PUCHAR)tag;
	info.cbTag = kGcmTagSize;
	info.pbMacContext = nullptr;
	info.cbMacContext = 0;
	info.cbAAD = 0;
	info.cbData = 0;
	info.dwFlags = 0;

	ULONG outLen = 0;
	st = BCryptEncrypt(hKey, (PUCHAR)plaintext, (ULONG)ptLen,
					   &info, nullptr, 0,
					   (PUCHAR)ciphertext, (ULONG)ptLen, &outLen, 0);

	BCryptDestroyKey(hKey);
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return st == 0;
}

static bool GcmDecrypt(const uint8_t key[32], const uint8_t nonce[12],
					   const uint8_t* aad, uint32_t aadLen,
					   const uint8_t* ciphertext, uint64_t ctLen,
					   uint8_t* plaintext, const uint8_t tag[16])
{
	if (ctLen > (uint64_t)ULONG_MAX)
		return false;

	BCRYPT_ALG_HANDLE hAlg = nullptr;
	BCRYPT_KEY_HANDLE hKey = nullptr;
	NTSTATUS st;

	st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
	if (st != 0) return false;

	st = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
						   (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
						   sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
	if (st != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

	st = BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
									(PUCHAR)key, kAesKeySize, 0);
	if (st != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
	RtlZeroMemory(&info, sizeof(info));
	info.cbSize = sizeof(info);
	info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
	info.pbNonce = (PUCHAR)nonce;
	info.cbNonce = kGcmNonceSize;
	info.pbAuthData = (PUCHAR)aad;
	info.cbAuthData = aadLen;
	info.pbTag = (PUCHAR)tag;
	info.cbTag = kGcmTagSize;
	info.pbMacContext = nullptr;
	info.cbMacContext = 0;
	info.cbAAD = 0;
	info.cbData = 0;
	info.dwFlags = 0;

	ULONG outLen = 0;
	st = BCryptDecrypt(hKey, (PUCHAR)ciphertext, (ULONG)ctLen,
					   &info, nullptr, 0,
					   (PUCHAR)plaintext, (ULONG)ctLen, &outLen, 0);

	BCryptDestroyKey(hKey);
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return st == 0;
}

//
//  Binary serialization
//

static void WriteU32(std::vector<uint8_t>& buf, uint32_t val)
{
	buf.push_back(val & 0xFF);
	buf.push_back((val >> 8) & 0xFF);
	buf.push_back((val >> 16) & 0xFF);
	buf.push_back((val >> 24) & 0xFF);
}

static void WriteU64(std::vector<uint8_t>& buf, uint64_t val)
{
	for (int i = 0; i < 8; i++)
		buf.push_back((val >> (i * 8)) & 0xFF);
}

static bool WriteString(std::vector<uint8_t>& buf, const std::string& s)
{
	if (s.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)s.size());
	buf.insert(buf.end(), s.begin(), s.end());
	return true;
}

static bool WriteUtf8String(std::vector<uint8_t>& buf, const std::wstring& w)
{
	std::string utf8 = WideToUtf8(w);
	StringGuard guard(utf8);
	return WriteString(buf, utf8);
}

static bool ReadU32(const uint8_t* data, uint64_t totalSize, uint64_t& offset, uint32_t& val)
{
	if (offset > totalSize || totalSize - offset < 4) return false;
	val = (uint32_t)data[offset] | ((uint32_t)data[offset + 1] << 8) |
		  ((uint32_t)data[offset + 2] << 16) | ((uint32_t)data[offset + 3] << 24);
	offset += 4;
	return true;
}

static bool ReadU64(const uint8_t* data, uint64_t totalSize, uint64_t& offset, uint64_t& val)
{
	if (offset > totalSize || totalSize - offset < 8) return false;
	val = 0;
	for (int i = 0; i < 8; i++)
		val |= (uint64_t)data[offset + i] << (i * 8);
	offset += 8;
	return true;
}

static bool ReadString(const uint8_t* data, uint64_t totalSize, uint64_t& offset, std::string& s)
{
	if (!s.empty())
		SecureZeroMemory(&s[0], s.size());
	s.clear();
	uint32_t len;
	if (!ReadU32(data, totalSize, offset, len)) return false;
	if (offset > totalSize || totalSize - offset < len) return false;
	s.assign((const char*)(data + offset), len);
	offset += len;
	return true;
}

static bool CountFits(uint32_t count, uint32_t maxCount, uint64_t remaining, uint64_t minItemSize)
{
	if (count > maxCount) return false;
	if (minItemSize > 0 && count > remaining / minItemSize) return false;
	return true;
}

static bool ValidateChunkedShape(uint64_t chunkCount, uint32_t chunkSize, uint64_t plainSize)
{
	if (chunkSize < kMinAttachmentChunkSize || chunkSize > kMaxAttachmentChunkSize)
		return false;
	if (plainSize == 0)
		return chunkCount == 0;
	uint64_t expectedChunks = (plainSize - 1) / chunkSize + 1;
	return chunkCount == expectedChunks;
}

static bool ValidateChunkedLayout(uint64_t chunkCount, uint32_t chunkSize, uint64_t plainSize,
								  uint64_t trailerRemaining, uint64_t& totalTrailerBytes)
{
	if (!ValidateChunkedShape(chunkCount, chunkSize, plainSize))
		return false;
	if (chunkCount > trailerRemaining / kChunkRecordHeaderSize)
		return false;
	uint64_t headerBytes = chunkCount * kChunkRecordHeaderSize;
	if (plainSize > trailerRemaining - headerBytes)
		return false;
	totalTrailerBytes = headerBytes + plainSize;
	return true;
}

//
//  Vault serialization
//

static bool SerializeVault(const Vault& vault, std::vector<uint8_t>& buf)
{
	buf.clear();

	// Vault name
	if (!WriteUtf8String(buf, vault.name)) return false;

	// Entry count
	if (vault.entries.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.entries.size());

	// Entries
	std::set<std::array<uint8_t, 16>> seenFileIds;
	for (const auto& e : vault.entries)
	{
		if (e.type > 3) return false;
		if (e.hasAttachment)
		{
			std::array<uint8_t, 16> fid = {};
			memcpy(fid.data(), e.fileId, 16);
			bool allZero = true;
			for (uint8_t b : fid)
			{
				if (b != 0) { allZero = false; break; }
			}
			if (allZero || !seenFileIds.insert(fid).second)
				return false;
		}
		buf.push_back(e.type);
		if (!WriteUtf8String(buf, e.title) ||
			!WriteUtf8String(buf, e.username) ||
			!WriteUtf8String(buf, e.password) ||
			!WriteUtf8String(buf, e.url) ||
			!WriteUtf8String(buf, e.note) ||
			!WriteUtf8String(buf, e.category) ||
			!WriteUtf8String(buf, e.fileName))
			return false;
		buf.push_back(e.hasAttachment ? 1 : 0);
		buf.insert(buf.end(), e.fileId, e.fileId + 16);
		buf.push_back(e.favorite ? 1 : 0);
		if (e.tags.size() > (size_t)UINT32_MAX) return false;
		WriteU32(buf, (uint32_t)e.tags.size());
		for (const auto& tag : e.tags)
			if (!WriteUtf8String(buf, tag)) return false;
		// Credit card fields
		if (!WriteUtf8String(buf, e.cardNumber) ||
			!WriteUtf8String(buf, e.cardholderName) ||
			!WriteUtf8String(buf, e.cardExpiration) ||
			!WriteUtf8String(buf, e.cardCvv))
			return false;
		// v9+: entry timestamps (Windows FILETIME UTC ticks; 0 = unset)
		WriteU64(buf, e.createdAt);
		WriteU64(buf, e.modifiedAt);
	}

	// Folders
	if (vault.folders.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.folders.size());
	for (const auto& f : vault.folders)
		if (!WriteUtf8String(buf, f)) return false;

	// Vault-level tags
	if (vault.tags.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.tags.size());
	for (const auto& t : vault.tags)
		if (!WriteUtf8String(buf, t)) return false;

	// Per-tab categories
	if (vault.passwordCategories.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.passwordCategories.size());
	for (const auto& c : vault.passwordCategories)
		if (!WriteUtf8String(buf, c)) return false;

	if (vault.noteCategories.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.noteCategories.size());
	for (const auto& c : vault.noteCategories)
		if (!WriteUtf8String(buf, c)) return false;

	if (vault.cardCategories.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.cardCategories.size());
	for (const auto& c : vault.cardCategories)
		if (!WriteUtf8String(buf, c)) return false;

	// v7+: attachment directory is kept inside the encrypted payload so the
	// vault file does not reveal attachment count, entry indices, sizes or
	// chunking layout.
	uint32_t attachmentCount = 0;
	for (const auto& e : vault.entries)
		if (e.hasAttachment) attachmentCount++;
	WriteU32(buf, attachmentCount);
	for (uint32_t i = 0; i < vault.entries.size(); i++)
	{
		const auto& e = vault.entries[i];
		if (!e.hasAttachment) continue;
		WriteU32(buf, i);
		buf.insert(buf.end(), e.fileNonce, e.fileNonce + kGcmNonceSize);
		buf.insert(buf.end(), e.fileTag, e.fileTag + kGcmTagSize);
		if (e.fileStorage)
		{
			buf.push_back(1);
			WriteU64(buf, e.fileStorage->chunkCount);
			WriteU32(buf, e.fileStorage->chunkSize);
			WriteU64(buf, e.fileStorage->plainSize);
		}
		else
		{
			buf.push_back(0);
			WriteU64(buf, (uint64_t)e.fileData.size());
		}
	}

	// v9+: per-folder timestamps for the Files tab.
	if (vault.folderTimestamps.size() > (size_t)UINT32_MAX) return false;
	WriteU32(buf, (uint32_t)vault.folderTimestamps.size());
	for (const auto& ft : vault.folderTimestamps)
	{
		if (!WriteUtf8String(buf, ft.path)) return false;
		WriteU64(buf, ft.createdAt);
		WriteU64(buf, ft.modifiedAt);
	}

	// Pad to a coarse block so the encrypted payload size hides the exact
	// metadata length. The random padding is never parsed.
	uint32_t rem = (uint32_t)(buf.size() % kMetadataPadBlock);
	if (rem != 0)
	{
		uint32_t padLen = kMetadataPadBlock - rem;
		size_t oldSize = buf.size();
		buf.resize(oldSize + padLen);
		if (!GenerateRandomBytes(buf.data() + oldSize, padLen))
			memset(buf.data() + oldSize, 0, padLen);
	}

	return true;
}

static bool DeserializeVault(const uint8_t* data, uint64_t size, uint32_t formatVersion, Vault& vault,
							 std::vector<AttachmentDirEntry>* attDir = nullptr)
{
	if (formatVersion < kMinSupportedFormatVersion || formatVersion > kVaultFormatVersion)
		return false;

	uint64_t offset = 0;
	std::string s;
	StringGuard sGuard(s);

	if (!ReadString(data, size, offset, s)) return false;
	vault.name = Utf8ToWide(s);

	uint32_t entryCount;
	if (!ReadU32(data, size, offset, entryCount)) return false;
	const uint64_t minEntryBytes = 67;
	if (!CountFits(entryCount, kMaxVaultEntries, size - offset, minEntryBytes))
		return false;

	vault.entries.clear();
	vault.entries.reserve(entryCount);
	std::set<std::array<uint8_t, 16>> seenFileIds;
	for (uint32_t i = 0; i < entryCount; i++)
	{
		VaultEntry e;
		if (offset >= size) return false;
		e.type = data[offset++];
		if (e.type > 3) return false;

		if (!ReadString(data, size, offset, s)) return false;
		e.title = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.username = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.password = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.url = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.note = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.category = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.fileName = Utf8ToWide(s);

		if (offset >= size) return false;
		e.hasAttachment = (data[offset++] != 0);

		if (size - offset < 16) return false;
		memcpy(e.fileId, data + offset, 16);
		offset += 16;

		if (e.hasAttachment)
		{
			std::array<uint8_t, 16> fid = {};
			memcpy(fid.data(), e.fileId, 16);
			bool allZero = true;
			for (uint8_t b : fid)
			{
				if (b != 0) { allZero = false; break; }
			}
			if (allZero || !seenFileIds.insert(fid).second)
				return false;
		}

		if (offset >= size) return false;
		e.favorite = (data[offset++] != 0);

		uint32_t tagCount;
		if (!ReadU32(data, size, offset, tagCount)) return false;
		if (!CountFits(tagCount, kMaxTagsPerEntry, size - offset, 4))
			return false;
		e.tags.reserve(tagCount);
		for (uint32_t j = 0; j < tagCount; j++)
		{
			if (!ReadString(data, size, offset, s)) return false;
			e.tags.push_back(Utf8ToWide(s));
		}

		if (!ReadString(data, size, offset, s)) return false;
		e.cardNumber = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.cardholderName = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.cardExpiration = Utf8ToWide(s);
		if (!ReadString(data, size, offset, s)) return false;
		e.cardCvv = Utf8ToWide(s);
		if (formatVersion >= 9)
		{
			if (!ReadU64(data, size, offset, e.createdAt)) return false;
			if (!ReadU64(data, size, offset, e.modifiedAt)) return false;
		}

		vault.entries.push_back(std::move(e));
	}

	uint32_t folderCount;
	if (!ReadU32(data, size, offset, folderCount)) return false;
	if (!CountFits(folderCount, kMaxVaultFolders, size - offset, 4))
		return false;
	vault.folders.clear();
	vault.folders.reserve(folderCount);
	for (uint32_t i = 0; i < folderCount; i++)
	{
		if (!ReadString(data, size, offset, s)) return false;
		vault.folders.push_back(Utf8ToWide(s));
	}

	uint32_t vaultTagCount;
	if (!ReadU32(data, size, offset, vaultTagCount)) return false;
	if (!CountFits(vaultTagCount, kMaxVaultTags, size - offset, 4))
		return false;
	vault.tags.clear();
	vault.tags.reserve(vaultTagCount);
	for (uint32_t i = 0; i < vaultTagCount; i++)
	{
		if (!ReadString(data, size, offset, s)) return false;
		vault.tags.push_back(Utf8ToWide(s));
	}

	vault.passwordCategories.clear();
	vault.noteCategories.clear();
	vault.cardCategories.clear();

	uint32_t pwCatCount;
	if (!ReadU32(data, size, offset, pwCatCount)) return false;
	if (!CountFits(pwCatCount, kMaxVaultCategories, size - offset, 4))
		return false;
	vault.passwordCategories.reserve(pwCatCount);
	for (uint32_t i = 0; i < pwCatCount; i++)
	{
		if (!ReadString(data, size, offset, s)) return false;
		vault.passwordCategories.push_back(Utf8ToWide(s));
	}

	uint32_t noteCatCount;
	if (!ReadU32(data, size, offset, noteCatCount)) return false;
	if (!CountFits(noteCatCount, kMaxVaultCategories, size - offset, 4))
		return false;
	vault.noteCategories.reserve(noteCatCount);
	for (uint32_t i = 0; i < noteCatCount; i++)
	{
		if (!ReadString(data, size, offset, s)) return false;
		vault.noteCategories.push_back(Utf8ToWide(s));
	}

	uint32_t cardCatCount;
	if (!ReadU32(data, size, offset, cardCatCount)) return false;
	if (!CountFits(cardCatCount, kMaxVaultCategories, size - offset, 4))
		return false;
	vault.cardCategories.reserve(cardCatCount);
	for (uint32_t i = 0; i < cardCatCount; i++)
	{
		if (!ReadString(data, size, offset, s)) return false;
		vault.cardCategories.push_back(Utf8ToWide(s));
	}

	uint32_t attCount = 0;
	if (!ReadU32(data, size, offset, attCount)) return false;
	const uint64_t minAttDirBytes = 4 + kGcmNonceSize + kGcmTagSize + 1 + 8;
	if (!CountFits(attCount, kMaxVaultAttachments, size - offset, minAttDirBytes) ||
		attCount > vault.entries.size())
	{
		return false;
	}
	if (attDir)
	{
		attDir->clear();
		attDir->reserve(attCount);
	}
	std::vector<bool> seenEntry(vault.entries.size(), false);
	for (uint32_t i = 0; i < attCount; i++)
	{
		AttachmentDirEntry d;
		if (!ReadU32(data, size, offset, d.entryIndex)) return false;
		if (d.entryIndex >= vault.entries.size()) return false;
		if (seenEntry[d.entryIndex]) return false;
		if (!vault.entries[d.entryIndex].hasAttachment) return false;
		seenEntry[d.entryIndex] = true;

		if (size - offset < kGcmNonceSize + kGcmTagSize + 1) return false;
		memcpy(d.nonce, data + offset, kGcmNonceSize);
		offset += kGcmNonceSize;
		memcpy(d.tag, data + offset, kGcmTagSize);
		offset += kGcmTagSize;
		d.chunked = (data[offset++] != 0);
		if (d.chunked)
		{
			if (!ReadU64(data, size, offset, d.chunkCount)) return false;
			if (!ReadU32(data, size, offset, d.chunkSize)) return false;
			if (!ReadU64(data, size, offset, d.plainSize)) return false;
			if (!ValidateChunkedShape(d.chunkCount, d.chunkSize, d.plainSize))
				return false;
		}
		else
		{
			if (!ReadU64(data, size, offset, d.plainSize)) return false;
		}
		if (attDir) attDir->push_back(d);
	}
	for (size_t i = 0; i < vault.entries.size(); i++)
	{
		if (vault.entries[i].hasAttachment && !seenEntry[i])
			return false;
	}

	vault.folderTimestamps.clear();
	if (formatVersion >= 9)
	{
		uint32_t ftCount = 0;
		if (!ReadU32(data, size, offset, ftCount)) return false;
		if (!CountFits(ftCount, kMaxVaultFolders, size - offset, 20))
			return false;
		vault.folderTimestamps.reserve(ftCount);
		for (uint32_t i = 0; i < ftCount; i++)
		{
			FolderTimestamp ft;
			if (!ReadString(data, size, offset, s)) return false;
			ft.path = Utf8ToWide(s);
			if (!ReadU64(data, size, offset, ft.createdAt)) return false;
			if (!ReadU64(data, size, offset, ft.modifiedAt)) return false;
			vault.folderTimestamps.push_back(std::move(ft));
		}
	}

	return true;
}

//
//  Vault file I/O
//

// Retrieves the current process user SID string and raw SID bytes.
static bool GetCurrentUserSidInfo(std::vector<uint8_t>& outTokenBuf, std::wstring& outSidString)
{
	HANDLE hToken = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
		return false;

	DWORD needed = 0;
	GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
	if (needed == 0)
	{
		CloseHandle(hToken);
		return false;
	}

	outTokenBuf.resize(needed);
	if (!GetTokenInformation(hToken, TokenUser, outTokenBuf.data(), needed, &needed))
	{
		CloseHandle(hToken);
		return false;
	}
	CloseHandle(hToken);

	auto* tokenUser = (TOKEN_USER*)outTokenBuf.data();
	LPWSTR sidStr = nullptr;
	if (!ConvertSidToStringSidW(tokenUser->User.Sid, &sidStr) || !sidStr)
		return false;

	outSidString = sidStr;
	LocalFree(sidStr);
	return true;
}

// Builds a protected DACL granting full access only to the current user SID.
// Caller must release the returned descriptor with LocalFree.
static PSECURITY_DESCRIPTOR CreateCurrentUserFileSecurityDescriptor(bool inheritableForDir = false)
{
	std::vector<uint8_t> tokenBuf;
	std::wstring sidStr;
	if (!GetCurrentUserSidInfo(tokenBuf, sidStr))
		return nullptr;

	std::wstring sddl = inheritableForDir
		? (L"D:P(A;OICI;FA;;;" + sidStr + L")")
		: (L"D:P(A;;FA;;;" + sidStr + L")");

	PSECURITY_DESCRIPTOR sd = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
			sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
		return nullptr;
	return sd;
}

// Verifies an existing handle is owned by the current user SID and is not a reparse point.
static bool VerifyOwnedNonReparseHandle(HANDLE h, PSID expectedOwnerSid, bool expectDirectory)
{
	BY_HANDLE_FILE_INFORMATION info = {};
	if (!GetFileInformationByHandle(h, &info))
		return false;
	if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
		return false;
	if (expectDirectory && !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
		return false;
	if (!expectDirectory && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
		return false;

	DWORD sdSize = 0;
	GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, nullptr, 0, &sdSize);
	if (sdSize == 0)
		return false;
	std::vector<uint8_t> sdBuf(sdSize);
	if (!GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, sdBuf.data(), sdSize, &sdSize))
		return false;

	PSID ownerSid = nullptr;
	BOOL ownerDefaulted = FALSE;
	if (!GetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)sdBuf.data(), &ownerSid, &ownerDefaulted) || !ownerSid)
		return false;

	return EqualSid(ownerSid, expectedOwnerSid) != FALSE;
}

static bool EnsureOwnedProtectedDir(const std::wstring& dirPath, PSID userSid, PSECURITY_DESCRIPTOR dirSd)
{
	SECURITY_ATTRIBUTES dirSa = {};
	dirSa.nLength = sizeof(dirSa);
	dirSa.lpSecurityDescriptor = dirSd;
	dirSa.bInheritHandle = FALSE;

	bool dirOk = CreateDirectoryW(dirPath.c_str(), &dirSa) != FALSE;
	DWORD dirErr = dirOk ? 0 : GetLastError();
	if (!dirOk && dirErr != ERROR_ALREADY_EXISTS)
		return false;

	HANDLE hDir = CreateFileW(dirPath.c_str(), READ_CONTROL | WRITE_DAC,
							  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
							  nullptr, OPEN_EXISTING,
							  FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
	if (hDir == INVALID_HANDLE_VALUE)
		return false;
	bool validDir = VerifyOwnedNonReparseHandle(hDir, userSid, true);
	if (validDir && dirErr == ERROR_ALREADY_EXISTS)
	{
		PACL dacl = nullptr;
		BOOL daclPresent = FALSE;
		BOOL daclDefaulted = FALSE;
		if (GetSecurityDescriptorDacl(dirSd, &daclPresent, &dacl, &daclDefaulted) && daclPresent)
		{
			if (SetSecurityInfo(hDir, SE_FILE_OBJECT,
								DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
								nullptr, nullptr, dacl, nullptr) != ERROR_SUCCESS)
			{
				validDir = false;
			}
		}
	}
	CloseHandle(hDir);
	if (!validDir)
		return false;
	SetFileAttributesW(dirPath.c_str(), FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
	return true;
}

static void CleanupStaleAttachmentStageFiles(const std::wstring& stageDir)
{
	std::wstring pattern = stageDir + L"\\att_*.tmp";
	WIN32_FIND_DATAW fd = {};
	HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
	if (hFind == INVALID_HANDLE_VALUE)
		return;
	do
	{
		if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
			continue;
		std::wstring candidate = stageDir + L"\\" + fd.cFileName;
		// Share mode 0 fails if any live instance still holds this stage file open.
		HANDLE hStale = CreateFileW(
			candidate.c_str(),
			DELETE | FILE_READ_ATTRIBUTES,
			0,
			nullptr,
			OPEN_EXISTING,
			FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
			nullptr);
		if (hStale != INVALID_HANDLE_VALUE)
			CloseHandle(hStale);
	} while (FindNextFileW(hFind, &fd));
	FindClose(hFind);
}

// Creates a uniquely named ciphertext staging file inside a private, non-indexed,
// current-user-owned directory (under %LOCALAPPDATA%\MCSN Vault, falling back to
// %TEMP%) with a protected DACL, CREATE_NEW / no reparse points, and a
// delete-on-close lifetime handle so orphaned files are removed even on crash.
static bool CreatePrivateAttachmentStageFile(std::wstring& outTempPath,
											 HANDLE& outHandle,
											 HANDLE& outLifetimeHandle)
{
	outTempPath.clear();
	outHandle = INVALID_HANDLE_VALUE;
	outLifetimeHandle = INVALID_HANDLE_VALUE;

	std::vector<uint8_t> tokenBuf;
	std::wstring sidStr;
	if (!GetCurrentUserSidInfo(tokenBuf, sidStr))
		return false;
	PSID userSid = ((TOKEN_USER*)tokenBuf.data())->User.Sid;

	PSECURITY_DESCRIPTOR dirSd = CreateCurrentUserFileSecurityDescriptor(true);
	if (!dirSd)
		return false;

	std::wstring stageDir;
	PWSTR localAppData = nullptr;
	if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &localAppData)) &&
		localAppData && localAppData[0] != L'\0')
	{
		std::wstring baseDir(localAppData);
		CoTaskMemFree(localAppData);
		while (!baseDir.empty() && (baseDir.back() == L'\\' || baseDir.back() == L'/'))
			baseDir.pop_back();
		std::wstring appDir = baseDir + L"\\MCSN Vault";
		if (EnsureOwnedProtectedDir(appDir, userSid, dirSd))
			stageDir = appDir + L"\\MCSN_Vault_Stage_" + sidStr;
	}
	else if (localAppData)
	{
		CoTaskMemFree(localAppData);
	}

	if (stageDir.empty())
	{
		wchar_t tempRoot[MAX_PATH] = {};
		DWORD dirLen = GetTempPathW(MAX_PATH, tempRoot);
		if (dirLen == 0 || dirLen >= MAX_PATH)
		{
			LocalFree(dirSd);
			return false;
		}
		stageDir = tempRoot;
		if (!stageDir.empty() && stageDir.back() != L'\\' && stageDir.back() != L'/')
			stageDir += L'\\';
		stageDir += L"MCSN_Vault_Stage_" + sidStr;
	}

	bool dirReady = EnsureOwnedProtectedDir(stageDir, userSid, dirSd);
	LocalFree(dirSd);
	if (!dirReady)
		return false;

	CleanupStaleAttachmentStageFiles(stageDir);

	PSECURITY_DESCRIPTOR fileSd = CreateCurrentUserFileSecurityDescriptor(false);
	if (!fileSd)
		return false;
	SECURITY_ATTRIBUTES fileSa = {};
	fileSa.nLength = sizeof(fileSa);
	fileSa.lpSecurityDescriptor = fileSd;
	fileSa.bInheritHandle = FALSE;

	static const wchar_t kHex[] = L"0123456789abcdef";
	for (int attempt = 0; attempt < 32; ++attempt)
	{
		uint8_t rnd[16] = {};
		if (!GenerateRandomBytes(rnd, sizeof(rnd)))
			break;

		std::wstring name = L"att_";
		name.reserve(4 + sizeof(rnd) * 2 + 4);
		for (uint8_t b : rnd)
		{
			name.push_back(kHex[(b >> 4) & 0xF]);
			name.push_back(kHex[b & 0xF]);
		}
		name += L".tmp";

		std::wstring candidate = stageDir + L"\\" + name;
		HANDLE h = CreateFileW(
			candidate.c_str(),
			GENERIC_WRITE | DELETE,
			FILE_SHARE_READ | FILE_SHARE_DELETE,
			&fileSa,
			CREATE_NEW,
			FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
				FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
			nullptr);
		if (h == INVALID_HANDLE_VALUE)
		{
			DWORD err = GetLastError();
			if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS)
				continue;
			break;
		}

		BY_HANDLE_FILE_INFORMATION fi = {};
		if (!GetFileInformationByHandle(h, &fi) ||
			(fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
		{
			CloseHandle(h);
			DeleteFileW(candidate.c_str());
			break;
		}

		HANDLE hLife = CreateFileW(
			candidate.c_str(),
			FILE_READ_ATTRIBUTES | DELETE,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			nullptr,
			OPEN_EXISTING,
			FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
			nullptr);
		if (hLife == INVALID_HANDLE_VALUE)
		{
			CloseHandle(h);
			DeleteFileW(candidate.c_str());
			break;
		}

		LocalFree(fileSd);
		outTempPath = std::move(candidate);
		outHandle = h;
		outLifetimeHandle = hLife;
		return true;
	}

	LocalFree(fileSd);
	return false;
}

static HANDLE OpenAttachmentStageForRead(const std::wstring& path)
{
	HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
						   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
						   nullptr,
						   OPEN_EXISTING,
						   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
						   nullptr);
	if (h == INVALID_HANDLE_VALUE)
		return INVALID_HANDLE_VALUE;

	BY_HANDLE_FILE_INFORMATION fi = {};
	if (!GetFileInformationByHandle(h, &fi) ||
		(fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
	{
		CloseHandle(h);
		return INVALID_HANDLE_VALUE;
	}
	return h;
}

static bool CreatePrivateTempVaultFile(const std::wstring& vaultPath,
									   std::wstring& outTempPath,
									   HANDLE& outHandle,
									   bool& outDispositionSet)
{
	outTempPath.clear();
	outHandle = INVALID_HANDLE_VALUE;
	outDispositionSet = false;

	PSECURITY_DESCRIPTOR sd = CreateCurrentUserFileSecurityDescriptor();
	if (!sd) return false;

	SECURITY_ATTRIBUTES sa = {};
	sa.nLength = sizeof(sa);
	sa.lpSecurityDescriptor = sd;
	sa.bInheritHandle = FALSE;

	static const wchar_t kHex[] = L"0123456789abcdef";
	HANDLE hFile = INVALID_HANDLE_VALUE;
	std::wstring candidate;

	for (int attempt = 0; attempt < 4; ++attempt)
	{
		uint8_t rnd[8] = {};
		if (!GenerateRandomBytes(rnd, sizeof(rnd)))
			break;
		std::wstring suffix;
		suffix.reserve(sizeof(rnd) * 2);
		for (uint8_t b : rnd)
		{
			suffix.push_back(kHex[(b >> 4) & 0x0F]);
			suffix.push_back(kHex[b & 0x0F]);
		}
		candidate = vaultPath + L"." + suffix + L".tmp";

		hFile = CreateFileW(candidate.c_str(), GENERIC_WRITE | DELETE, 0, &sa,
							CREATE_NEW,
							FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
								FILE_FLAG_OPEN_REPARSE_POINT,
							nullptr);
		if (hFile != INVALID_HANDLE_VALUE)
			break;
		if (GetLastError() != ERROR_FILE_EXISTS)
			break;
	}

	LocalFree(sd);
	if (hFile == INVALID_HANDLE_VALUE)
		return false;

	if (!IsRegularNonReparseHandle(hFile))
	{
		CloseHandle(hFile);
		DeleteFileW(candidate.c_str());
		return false;
	}

	// Mark the temp file delete-on-close while writing so a crash or kill
	// leaves no ciphertext copy behind. Cleared right before ReplaceFileW /
	// MoveFileExW once all data has been flushed.
	FILE_DISPOSITION_INFO delInfo = {};
	delInfo.DeleteFile = TRUE;
	outDispositionSet = SetFileInformationByHandle(
		hFile, FileDispositionInfo, &delInfo, sizeof(delInfo)) != FALSE;

	outTempPath = std::move(candidate);
	outHandle = hFile;
	return true;
}

static bool AtomicReplaceTempFile(const std::wstring& tempPath, const std::wstring& path);

static bool WriteVaultFile(const std::wstring& path, Vault& vault,
						   const uint8_t* plaintext, uint64_t ptLen,
						   VaultProgressFn progress = nullptr, void* progressCtx = nullptr)
{
	// A fresh nonce is required for every encryption under the same key;
	// reusing one would repeat the GCM keystream and break authentication.
	if (!GenerateRandomBytes(vault.nonce, kGcmNonceSize)) return false;

	// Total bytes that will be written, used to report save progress.
	uint64_t totalWork = kVaultHeaderSize + ptLen;
	for (const auto& e : vault.entries)
	{
		if (!e.hasAttachment) continue;
		if (e.fileStorage)
			totalWork += e.fileStorage->chunkCount * (uint64_t)kChunkRecordHeaderSize + e.fileStorage->plainSize;
		else
			totalWork += e.fileData.size();
	}
	uint64_t doneWork = 0;
	auto report = [&](uint64_t delta)
	{
		doneWork += delta;
		if (progress) progress(progressCtx, doneWork, totalWork);
	};

	// Build header
	uint8_t header[kVaultHeaderSize];
	memcpy(header, kVaultMagic, 8);

	// Format version
	header[8] = kVaultFormatVersion & 0xFF;
	header[9] = (kVaultFormatVersion >> 8) & 0xFF;
	header[10] = (kVaultFormatVersion >> 16) & 0xFF;
	header[11] = (kVaultFormatVersion >> 24) & 0xFF;

	// Salt
	memcpy(&header[12], vault.salt, 16);

	// Argon2 params
	auto writeU32 = [](uint8_t* p, uint32_t v) {
		p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
		p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
	};
	writeU32(&header[28], vault.tCost);
	writeU32(&header[32], vault.mCost);
	writeU32(&header[36], vault.lanes);
	writeU32(&header[40], vault.threads);

	// Nonce
	memcpy(&header[44], vault.nonce, 12);

	// The GCM tag lives inside the header, but it is only known after
	// encryption. Zero it here so the AAD is identical on encrypt and decrypt;
	// otherwise every vault would fail to reopen.
	memset(&header[56], 0, kGcmTagSize);

	// Payload size
	uint64_t payloadSize = ptLen;
	for (int i = 0; i < 8; i++)
		header[72 + i] = (payloadSize >> (i * 8)) & 0xFF;

	// Encrypt metadata payload with a per-save domain-separated HKDF-SHA256 subkey
	uint8_t metaKey[32] = {};
	KeyGuard metaKeyGuard(metaKey, sizeof(metaKey));
	if (!DeriveMetadataKey(vault.key, vault.salt, vault.nonce, metaKey))
		return false;

	std::vector<uint8_t> ciphertext(ptLen);
	VecGuard ciphertextGuard(ciphertext);
	uint8_t tag[kGcmTagSize];
	if (!GcmEncrypt(metaKey, vault.nonce, header, kVaultHeaderSize,
					 plaintext, ptLen, ciphertext.data(), tag))
		return false;

	// Write tag into header
	memcpy(&header[56], tag, kGcmTagSize);

	// Atomic write: private temp file (same directory / volume) + replace
	std::wstring tempPath;
	HANDLE hFile = INVALID_HANDLE_VALUE;
	bool dispositionSet = false;
	if (!CreatePrivateTempVaultFile(path, tempPath, hFile, dispositionSet))
		return false;

	bool success = true;
	DWORD written = 0;

	// Write header
	if (!WriteFile(hFile, header, kVaultHeaderSize, &written, nullptr) || written != kVaultHeaderSize)
	{
		success = false;
	}
	else
	{
		report(kVaultHeaderSize);
	}

	// Write ciphertext in chunks
	if (success)
	{
		uint64_t offset = 0;
		const uint32_t chunkSize = 65536;
		while (offset < ciphertext.size())
		{
			uint32_t toWrite = (uint32_t)std::min<uint64_t>(chunkSize, ciphertext.size() - offset);
			if (!WriteFile(hFile, (const char*)ciphertext.data() + offset, toWrite, &written, nullptr)
				|| written != toWrite)
			{
				success = false;
				break;
			}
			offset += toWrite;
			report(toWrite);
		}
	}

	// Write attachment segments. v7: only raw encrypted chunk records / ciphertext,
	// with no count, entry indices or sizes in the clear. The attachment
	// directory lives in the encrypted metadata payload.
	if (success)
	{
		for (uint32_t i = 0; i < vault.entries.size() && success; i++)
		{
			const auto& e = vault.entries[i];
			if (!e.hasAttachment) continue;

			if (e.fileStorage)
			{
				uint64_t chunkCount = e.fileStorage->chunkCount;
				HANDLE hAttRaw = OpenAttachmentStageForRead(e.fileStorage->tempPath);
				if (hAttRaw == INVALID_HANDLE_VALUE)
				{
					success = false;
					break;
				}
				HandleGuard hAttGuard(hAttRaw);

				std::vector<uint8_t> buffer(kStreamBufferSize);
				VecGuard bufferGuard(buffer);
				// Each chunk record is nonce + tag + uint32 plaintext length + ciphertext.
				for (uint64_t chunk = 0; chunk < chunkCount && success; chunk++)
				{
					uint8_t recordHeader[kChunkRecordHeaderSize];
					DWORD got = 0;
					if (!ReadFile(hAttGuard, recordHeader, kChunkRecordHeaderSize, &got, nullptr) ||
						got != kChunkRecordHeaderSize)
					{
						success = false;
						break;
					}
					uint32_t chunkLen = (uint32_t)recordHeader[28] |
						((uint32_t)recordHeader[29] << 8) |
						((uint32_t)recordHeader[30] << 16) |
						((uint32_t)recordHeader[31] << 24);
					if (chunkLen > e.fileStorage->chunkSize)
					{
						success = false;
						break;
					}
					if (!WriteFile(hFile, recordHeader, kChunkRecordHeaderSize, &written, nullptr) ||
						written != kChunkRecordHeaderSize)
					{
						success = false;
						break;
					}
					report(kChunkRecordHeaderSize);
					uint32_t chunkLeft = chunkLen;
					while (chunkLeft > 0 && success)
					{
						uint32_t toMove = std::min<uint32_t>(kStreamBufferSize, chunkLeft);
						if (!ReadFile(hAttGuard, buffer.data(), toMove, &got, nullptr) || got != toMove)
						{
							success = false;
							break;
						}
						if (!WriteFile(hFile, buffer.data(), toMove, &written, nullptr) || written != toMove)
						{
							success = false;
							break;
						}
						chunkLeft -= toMove;
						report(toMove);
					}
				}
				continue;
			}

			uint64_t ctSize = e.fileData.size();
			uint64_t attOffset = 0;
			const uint32_t attChunkSize = 65536;
			while (attOffset < ctSize)
			{
				uint32_t toWrite = (uint32_t)std::min<uint64_t>(attChunkSize, ctSize - attOffset);
				if (!WriteFile(hFile, (const char*)e.fileData.data() + attOffset, toWrite, &written, nullptr)
					|| written != toWrite)
				{
					success = false;
					break;
				}
				attOffset += toWrite;
				report(toWrite);
			}
		}
	}

	if (success && !FlushFileBuffers(hFile))
		success = false;

	// Keep the delete-on-close disposition on any failure so CloseHandle
	// removes the partial file; clear it only right before atomic replace.
	if (success && dispositionSet)
	{
		FILE_DISPOSITION_INFO keepInfo = {};
		keepInfo.DeleteFile = FALSE;
		if (!SetFileInformationByHandle(hFile, FileDispositionInfo, &keepInfo, sizeof(keepInfo)))
			success = false;
	}

	CloseHandle(hFile);

	if (!success)
	{
		DeleteFileW(tempPath.c_str());
		return false;
	}

	return AtomicReplaceTempFile(tempPath, path);
}

static bool AtomicReplaceTempFile(const std::wstring& tempPath, const std::wstring& path)
	{
		// Atomically replace an existing file with ReplaceFileW (preserving
		// destination metadata/ACLs on the same volume), or move into place for a
		// brand-new file.
		bool replaced = false;
		DWORD replaceErr = ERROR_SUCCESS;
		DWORD destAttrs = GetFileAttributesW(path.c_str());
		if (destAttrs != INVALID_FILE_ATTRIBUTES)
		{
			if ((destAttrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0)
			{
				if (ReplaceFileW(path.c_str(), tempPath.c_str(), nullptr,
								 REPLACEFILE_WRITE_THROUGH | REPLACEFILE_IGNORE_MERGE_ERRORS,
								 nullptr, nullptr))
				{
					replaced = true;
				}
				else
				{
					replaceErr = GetLastError();
					if (replaceErr == ERROR_FILE_NOT_FOUND)
					{
						replaced = MoveFileExW(tempPath.c_str(), path.c_str(),
											   MOVEFILE_WRITE_THROUGH) != FALSE;
					}
					else if (replaceErr == ERROR_INVALID_FUNCTION || replaceErr == ERROR_NOT_SUPPORTED)
					{
						replaced = MoveFileExW(tempPath.c_str(), path.c_str(),
											   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
					}
				}
			}
		}
		else
		{
			DWORD attrErr = GetLastError();
			if (attrErr == ERROR_FILE_NOT_FOUND || attrErr == ERROR_PATH_NOT_FOUND)
			{
				replaced = MoveFileExW(tempPath.c_str(), path.c_str(),
									   MOVEFILE_WRITE_THROUGH) != FALSE;
			}
		}

		if (!replaced)
		{
			// Leave the replacement intact in the rare ERROR_UNABLE_TO_MOVE_REPLACEMENT_2
			// case where ReplaceFileW has already renamed the original file away.
			if (replaceErr != ERROR_UNABLE_TO_MOVE_REPLACEMENT_2)
				DeleteFileW(tempPath.c_str());
			return false;
		}

		return true;
	}

	bool WritePrivateFileAtomic(const std::wstring& destPath, const uint8_t* data, size_t size,
								std::wstring* outError)
	{
		DWORD existingAttrs = GetFileAttributesW(destPath.c_str());
		if (existingAttrs != INVALID_FILE_ATTRIBUTES &&
			(existingAttrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
		{
			if (outError) *outError = L"The destination path must be a regular file (not a directory or link).";
			return false;
		}

		std::wstring tempPath;
		HANDLE hFile = INVALID_HANDLE_VALUE;
		bool dispositionSet = false;
		if (!CreatePrivateTempVaultFile(destPath, tempPath, hFile, dispositionSet))
		{
			if (outError) *outError = L"Could not create a private temporary file at the selected location.";
			return false;
		}

		bool success = true;
		size_t offset = 0;
		while (offset < size)
		{
			DWORD toWrite = (DWORD)std::min<size_t>(kStreamBufferSize, size - offset);
			DWORD written = 0;
			if (!WriteFile(hFile, data + offset, toWrite, &written, nullptr) || written != toWrite)
			{
				success = false;
				break;
			}
			offset += toWrite;
		}

		if (success && !FlushFileBuffers(hFile))
			success = false;

		if (success && dispositionSet)
		{
			FILE_DISPOSITION_INFO keepInfo = {};
			keepInfo.DeleteFile = FALSE;
			if (!SetFileInformationByHandle(hFile, FileDispositionInfo, &keepInfo, sizeof(keepInfo)))
				success = false;
		}

		CloseHandle(hFile);

		if (!success)
		{
			DeleteFileW(tempPath.c_str());
			if (outError) *outError = L"Failed to write the file.";
			return false;
		}

		if (!AtomicReplaceTempFile(tempPath, destPath))
		{
			if (outError) *outError = L"Could not replace the destination file.";
			return false;
		}

		return true;
	}

	//
	//  Public API
	//

	AttachmentStorage::~AttachmentStorage()
{
	if (lifetimeHandle != INVALID_HANDLE_VALUE && lifetimeHandle != nullptr)
	{
		CloseHandle(lifetimeHandle);
		lifetimeHandle = INVALID_HANDLE_VALUE;
	}
	if (!tempPath.empty())
		DeleteFileW(tempPath.c_str());
}

static void WipeWString(std::wstring& s)
{
	if (!s.empty())
		SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
	s.clear();
	s.shrink_to_fit();
}

static void WipeWStringList(std::vector<std::wstring>& list)
{
	for (auto& s : list)
		WipeWString(s);
	list.clear();
	list.shrink_to_fit();
}

void ProtectVaultKey(Vault& vault)
{
	if (!vault.keyLocked && LockSecret(vault.key, sizeof(vault.key)))
		vault.keyLocked = true;
}

void LockVault(Vault& vault)
{
	if (vault.keyLocked)
	{
		UnlockSecret(vault.key, sizeof(vault.key));
		vault.keyLocked = false;
	}
	SecureZeroMemory(vault.key, 32);
	for (auto& e : vault.entries)
	{
		WipeWString(e.title);
		WipeWString(e.username);
		WipeWString(e.password);
		WipeWString(e.url);
		WipeWString(e.note);
		WipeWString(e.category);
		WipeWString(e.fileName);
		WipeWString(e.cardNumber);
		WipeWString(e.cardholderName);
		WipeWString(e.cardExpiration);
		WipeWString(e.cardCvv);
		WipeWStringList(e.tags);
		if (!e.fileData.empty())
			SecureZeroMemory(e.fileData.data(), e.fileData.size());
		e.fileData.clear();
		e.fileData.shrink_to_fit();
		e.fileStorage.reset();
		e.fileSize = 0;
		SecureZeroMemory(e.fileNonce, kGcmNonceSize);
		SecureZeroMemory(e.fileTag, kGcmTagSize);
		SecureZeroMemory(e.fileId, 16);
		e.hasAttachment = false;
		e.type = 0;
		e.favorite = false;
		e.usesDerivedKey = false;
		e.createdAt = 0;
		e.modifiedAt = 0;
	}
	vault.entries.clear();
	vault.entries.shrink_to_fit();
	WipeWString(vault.name);
	WipeWStringList(vault.folders);
	for (auto& ft : vault.folderTimestamps)
	{
		WipeWString(ft.path);
		ft.createdAt = 0;
		ft.modifiedAt = 0;
	}
	vault.folderTimestamps.clear();
	vault.folderTimestamps.shrink_to_fit();
	WipeWStringList(vault.passwordCategories);
	WipeWStringList(vault.noteCategories);
	WipeWStringList(vault.cardCategories);
	WipeWStringList(vault.tags);
	SecureZeroMemory(vault.salt, sizeof(vault.salt));
	SecureZeroMemory(vault.nonce, sizeof(vault.nonce));
	SecureZeroMemory(vault.tag, sizeof(vault.tag));
	vault.tCost = 0;
	vault.mCost = 0;
	vault.lanes = 0;
	vault.threads = 0;
	vault.formatVersion = 0;
	vault.unlocked = false;
}

bool DecryptAttachment(const Vault& vault, uint32_t entryIndex, std::vector<uint8_t>& plaintext)
{
	if (entryIndex >= vault.entries.size()) return false;
	const auto& e = vault.entries[entryIndex];
	if (!e.hasAttachment) return false;

	uint8_t derivedKey[32] = {};
	KeyGuard derivedGuard(derivedKey, sizeof(derivedKey));
	const uint8_t* attKey = vault.key;
	if (e.usesDerivedKey)
	{
		if (!DeriveAttachmentKey(vault.key, vault.salt, e.fileId, derivedKey))
			return false;
		attKey = derivedKey;
	}

	if (e.fileStorage)
	{
		if (!ValidateChunkedShape(e.fileStorage->chunkCount, e.fileStorage->chunkSize,
								  e.fileStorage->plainSize))
			return false;

		// Decrypt straight into memory so no plaintext temp file is ever written.
		if (e.fileStorage->plainSize > (uint64_t)SIZE_MAX) return false;
		plaintext.resize((size_t)e.fileStorage->plainSize);
		MemLock ptLock(plaintext.data(), plaintext.size());

		HANDLE hInRaw = OpenAttachmentStageForRead(e.fileStorage->tempPath);
		if (hInRaw == INVALID_HANDLE_VALUE)
		{
			if (!plaintext.empty())
				SecureZeroMemory(plaintext.data(), plaintext.size());
			plaintext.clear();
			plaintext.shrink_to_fit();
			return false;
		}
		HandleGuard hIn(hInRaw);

		const uint32_t chunkSize = e.fileStorage->chunkSize;
		std::vector<uint8_t> ct(chunkSize);
		std::vector<uint8_t> pt(chunkSize);
		VecGuard ctGuard(ct);
		VecGuard ptGuard(pt);
		MemLock chunkLock(pt.data(), pt.size());
		bool ok = true;
		uint64_t outOff = 0;

		for (uint64_t chunk = 0; chunk < e.fileStorage->chunkCount && ok; chunk++)
		{
			uint8_t recordHeader[kChunkRecordHeaderSize];
			DWORD got = 0;
			if (!ReadFile(hIn, recordHeader, kChunkRecordHeaderSize, &got, nullptr) ||
				got != kChunkRecordHeaderSize)
			{
				ok = false;
				break;
			}
			uint32_t chunkLen = (uint32_t)recordHeader[28] |
				((uint32_t)recordHeader[29] << 8) |
				((uint32_t)recordHeader[30] << 16) |
				((uint32_t)recordHeader[31] << 24);
			if (chunkLen > chunkSize)
			{
				ok = false;
				break;
			}
			uint32_t left = chunkLen;
			uint32_t pos = 0;
			while (left > 0)
			{
				if (!ReadFile(hIn, ct.data() + pos, left, &got, nullptr) || got != left)
				{
					ok = false;
					break;
				}
				pos += got;
				left -= got;
			}
			if (!ok) break;

			uint8_t aad[16 + 8];
			memcpy(aad, e.fileId, 16);
			for (int i = 0; i < 8; i++)
				aad[16 + i] = (uint8_t)(chunk >> (i * 8));

			if (!GcmDecrypt(attKey, recordHeader, aad, sizeof(aad),
							ct.data(), chunkLen, pt.data(), recordHeader + kGcmNonceSize))
			{
				ok = false;
				break;
			}
			if (chunkLen > plaintext.size() - outOff)
			{
				ok = false;
				break;
			}
			if (chunkLen > 0)
				memcpy(plaintext.data() + outOff, pt.data(), chunkLen);
			outOff += chunkLen;
		}

		if (!ok || outOff != plaintext.size())
		{
			if (!plaintext.empty())
				SecureZeroMemory(plaintext.data(), plaintext.size());
			plaintext.clear();
			plaintext.shrink_to_fit();
			return false;
		}
		return true;
	}

	plaintext.resize(e.fileData.size());
	MemLock ptLock(plaintext.data(), plaintext.size());
	if (!GcmDecrypt(attKey, e.fileNonce, e.fileId, 16,
					e.fileData.data(), e.fileData.size(),
					plaintext.data(), e.fileTag))
	{
		if (!plaintext.empty())
			SecureZeroMemory(plaintext.data(), plaintext.size());
		plaintext.clear();
		plaintext.shrink_to_fit();
		return false;
	}
	return true;
}

bool GetAttachmentPlaintextSize(const Vault& vault, uint32_t entryIndex, uint64_t& plainSize)
{
	if (entryIndex >= vault.entries.size()) return false;
	const auto& e = vault.entries[entryIndex];
	if (!e.hasAttachment) return false;

	if (e.fileStorage)
	{
		plainSize = e.fileStorage->plainSize;
		return true;
	}
	plainSize = e.fileData.size();
	return true;
}

bool DecryptAttachmentToHandle(const Vault& vault, uint32_t entryIndex, HANDLE hOut,
							   VaultProgressFn progress, void* progressCtx)
{
	if (entryIndex >= vault.entries.size()) return false;
	const auto& e = vault.entries[entryIndex];
	if (!e.hasAttachment) return false;

	if (!e.fileStorage)
	{
		std::vector<uint8_t> plain;
		VecGuard plainGuard(plain);
		if (!DecryptAttachment(vault, entryIndex, plain)) return false;

		bool ok = true;
		uint64_t off = 0;
		while (off < plain.size())
		{
			DWORD written = 0;
			DWORD toWrite = (DWORD)std::min<uint64_t>(kStreamBufferSize, plain.size() - off);
			if (!WriteFile(hOut, plain.data() + off, toWrite, &written, nullptr) || written != toWrite)
			{
				ok = false;
				break;
			}
			off += toWrite;
			if (progress) progress(progressCtx, off, plain.size());
		}
		if (!plain.empty())
			SecureZeroMemory(plain.data(), plain.size());
		plain.clear();
		plain.shrink_to_fit();
		return ok;
	}

	if (!ValidateChunkedShape(e.fileStorage->chunkCount, e.fileStorage->chunkSize,
							  e.fileStorage->plainSize))
		return false;

	HANDLE hInRaw = OpenAttachmentStageForRead(e.fileStorage->tempPath);
	if (hInRaw == INVALID_HANDLE_VALUE) return false;
	HandleGuard hIn(hInRaw);

	uint8_t derivedKey[32] = {};
	KeyGuard derivedGuard(derivedKey, sizeof(derivedKey));
	const uint8_t* attKey = vault.key;
	if (e.usesDerivedKey)
	{
		if (!DeriveAttachmentKey(vault.key, vault.salt, e.fileId, derivedKey))
			return false;
		attKey = derivedKey;
	}

	const uint32_t chunkSize = e.fileStorage->chunkSize;
	std::vector<uint8_t> ct(chunkSize);
	std::vector<uint8_t> pt(chunkSize);
	VecGuard ctGuard(ct);
	VecGuard ptGuard(pt);
	MemLock ptLock(pt.data(), pt.size());
	bool ok = true;
	uint64_t totalWritten = 0;

	for (uint64_t chunk = 0; chunk < e.fileStorage->chunkCount && ok; chunk++)
	{
		uint8_t recordHeader[kChunkRecordHeaderSize];
		DWORD got = 0;
		if (!ReadFile(hIn, recordHeader, kChunkRecordHeaderSize, &got, nullptr) ||
			got != kChunkRecordHeaderSize)
		{
			ok = false;
			break;
		}
		uint32_t chunkLen = (uint32_t)recordHeader[28] |
			((uint32_t)recordHeader[29] << 8) |
			((uint32_t)recordHeader[30] << 16) |
			((uint32_t)recordHeader[31] << 24);
		if (chunkLen > chunkSize || chunkLen > e.fileStorage->plainSize - totalWritten)
		{
			ok = false;
			break;
		}
		uint32_t left = chunkLen;
		uint32_t pos = 0;
		while (left > 0)
		{
			if (!ReadFile(hIn, ct.data() + pos, left, &got, nullptr) || got != left)
			{
				ok = false;
				break;
			}
			pos += got;
			left -= got;
		}
		if (!ok) break;

		// AAD binds the chunk to the entry id and its index so chunks cannot be
		// reordered, duplicated, or moved between entries.
		uint8_t aad[16 + 8];
		memcpy(aad, e.fileId, 16);
		for (int i = 0; i < 8; i++)
			aad[16 + i] = (uint8_t)(chunk >> (i * 8));

		if (!GcmDecrypt(attKey, recordHeader, aad, sizeof(aad),
						ct.data(), chunkLen, pt.data(), recordHeader + kGcmNonceSize))
		{
			ok = false;
			break;
		}

		uint64_t off = 0;
		while (off < chunkLen)
		{
			DWORD written = 0;
			DWORD toWrite = (DWORD)std::min<uint64_t>(kStreamBufferSize, chunkLen - off);
			if (!WriteFile(hOut, pt.data() + off, toWrite, &written, nullptr) || written != toWrite)
			{
				ok = false;
				break;
			}
			off += toWrite;
		}
		if (ok)
		{
			totalWritten += chunkLen;
			if (progress)
				progress(progressCtx, totalWritten, e.fileStorage->plainSize);
		}
	}

	return ok && totalWritten == e.fileStorage->plainSize;
}

bool DecryptAttachmentToFile(const Vault& vault, uint32_t entryIndex, const std::wstring& destPath,
							 VaultProgressFn progress, void* progressCtx)
{
	DWORD destAttrs = GetFileAttributesW(destPath.c_str());
	if (destAttrs != INVALID_FILE_ATTRIBUTES &&
		(destAttrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
		return false;

	HANDLE hOutRaw = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr,
								 CREATE_ALWAYS,
								 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
								 nullptr);
	if (hOutRaw == INVALID_HANDLE_VALUE) return false;
	HandleGuard hOut(hOutRaw);
	if (!IsRegularNonReparseHandle(hOut))
		return false;

	bool ok = DecryptAttachmentToHandle(vault, entryIndex, hOut, progress, progressCtx);
	if (ok && !FlushFileBuffers(hOut))
		ok = false;
	hOut.Reset();
	if (!ok) SecureDeleteFile(destPath);
	return ok;
}

static bool EncryptAttachmentFileInternal(const uint8_t* key, bool keyIsDerived,
										  const std::wstring& sourcePath,
										  const uint8_t* aad, uint32_t aadLen, VaultEntry& entry,
										  VaultProgressFn progress, void* progressCtx)
{
	if (!aad || aadLen != 16)
		return false;

	HANDLE hInRaw = CreateFileW(sourcePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
								OPEN_EXISTING,
								FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN |
									FILE_FLAG_OPEN_REPARSE_POINT,
								nullptr);
	if (hInRaw == INVALID_HANDLE_VALUE) return false;
	HandleGuard hIn(hInRaw);
	if (!IsRegularNonReparseHandle(hIn))
		return false;

	LARGE_INTEGER fileSize;
	if (!GetFileSizeEx(hIn, &fileSize) || fileSize.QuadPart < 0)
		return false;
	uint64_t plainSize = (uint64_t)fileSize.QuadPart;

	std::wstring tempFile;
	HANDLE hOutRaw = INVALID_HANDLE_VALUE;
	HANDLE hLifeRaw = INVALID_HANDLE_VALUE;
	if (!CreatePrivateAttachmentStageFile(tempFile, hOutRaw, hLifeRaw))
		return false;
	HandleGuard hOut(hOutRaw);
	HandleGuard hLife(hLifeRaw);

	const uint32_t chunkSize = kAttachmentChunkSize;
	std::vector<uint8_t> pt(chunkSize);
	std::vector<uint8_t> ct(chunkSize);
	VecGuard ptGuard(pt);
	VecGuard ctGuard(ct);
	MemLock ptLock(pt.data(), pt.size());
	uint64_t chunkCount = 0;
	uint64_t remaining = plainSize;
	bool ok = true;

	while (remaining > 0 && ok)
	{
		uint32_t toRead = (uint32_t)std::min<uint64_t>(chunkSize, remaining);
		uint32_t got = 0;
		while (got < toRead)
		{
			DWORD n = 0;
			if (!ReadFile(hIn, pt.data() + got, toRead - got, &n, nullptr) || n == 0)
			{
				ok = false;
				break;
			}
			got += n;
		}
		if (!ok) break;

		uint8_t nonce[kGcmNonceSize];
		uint8_t tag[kGcmTagSize];
		if (!GenerateRandomBytes(nonce, kGcmNonceSize))
		{
			ok = false;
			break;
		}

		uint8_t chunkAad[16 + 8];
		memcpy(chunkAad, aad, 16);
		for (int i = 0; i < 8; i++)
			chunkAad[16 + i] = (uint8_t)(chunkCount >> (i * 8));

		if (!GcmEncrypt(key, nonce, chunkAad, sizeof(chunkAad),
						pt.data(), toRead, ct.data(), tag))
		{
			ok = false;
			break;
		}

		uint8_t recordHeader[kChunkRecordHeaderSize];
		memcpy(recordHeader, nonce, kGcmNonceSize);
		memcpy(recordHeader + kGcmNonceSize, tag, kGcmTagSize);
		recordHeader[28] = (uint8_t)(toRead);
		recordHeader[29] = (uint8_t)(toRead >> 8);
		recordHeader[30] = (uint8_t)(toRead >> 16);
		recordHeader[31] = (uint8_t)(toRead >> 24);

		DWORD written = 0;
		if (!WriteFile(hOut, recordHeader, kChunkRecordHeaderSize, &written, nullptr) ||
			written != kChunkRecordHeaderSize)
		{
			ok = false;
			break;
		}
		uint32_t off = 0;
		while (off < toRead)
		{
			DWORD toWrite = (DWORD)std::min<uint64_t>(kStreamBufferSize, toRead - off);
			if (!WriteFile(hOut, ct.data() + off, toWrite, &written, nullptr) || written != toWrite)
			{
				ok = false;
				break;
			}
			off += toWrite;
		}

		remaining -= toRead;
		chunkCount++;
		if (progress) progress(progressCtx, plainSize - remaining, plainSize);
	}

	if (ok && !FlushFileBuffers(hOut))
		ok = false;
	hOut.Reset();

	if (!ok)
	{
		DeleteFileW(tempFile.c_str());
		return false;
	}

	auto storage = std::make_shared<AttachmentStorage>();
	storage->tempPath = std::move(tempFile);
	storage->lifetimeHandle = hLife.Release();
	storage->plainSize = plainSize;
	storage->chunkCount = chunkCount;
	storage->chunkSize = chunkSize;

	entry.fileStorage = storage;
	entry.fileSize = plainSize;
	entry.fileData.clear();
	entry.hasAttachment = true;
	entry.usesDerivedKey = keyIsDerived;
	return true;
}

bool EncryptAttachmentFile(const uint8_t* key, const std::wstring& sourcePath,
						   const uint8_t* aad, uint32_t aadLen, VaultEntry& entry,
						   VaultProgressFn progress, void* progressCtx)
{
	return EncryptAttachmentFileInternal(key, false, sourcePath, aad, aadLen, entry,
										 progress, progressCtx);
}

bool EncryptAttachmentFile(const Vault& vault, const std::wstring& sourcePath,
						   const uint8_t* aad, uint32_t aadLen, VaultEntry& entry,
						   VaultProgressFn progress, void* progressCtx)
{
	if (!aad || aadLen != 16)
		return false;

	uint8_t fileId[16] = {};
	memcpy(fileId, aad, 16);

	uint8_t attKey[32] = {};
	KeyGuard attKeyGuard(attKey, sizeof(attKey));
	if (!DeriveAttachmentKey(vault.key, vault.salt, fileId, attKey))
		return false;

	return EncryptAttachmentFileInternal(attKey, true, sourcePath, fileId, 16, entry,
										 progress, progressCtx);
}

bool IsWeakMasterPassword(const std::wstring& password)
{
	if (password.size() < Vault::kMinMasterPasswordLength)
		return true;
	std::wstring normalized = NormalizePassword(password);
	WStringGuard normGuard(normalized);
	if (normalized.size() < Vault::kMinMasterPasswordLength)
		return true;

	std::set<wchar_t> uniqueChars;
	for (wchar_t ch : normalized)
		uniqueChars.insert(ch);
	if (uniqueChars.size() < 4)
		return true;

	std::wstring lower;
	WStringGuard lowerGuard(lower);
	lower.reserve(normalized.size());
	for (wchar_t ch : normalized)
		lower.push_back((wchar_t)towlower(ch));

	// Reject pure ascending/descending alphanumeric runs (e.g. "123456789012", "abcdefghijkl").
	bool isRun = true;
	int runDir = 0;
	for (size_t i = 1; i < lower.size(); ++i)
	{
		wchar_t prev = lower[i - 1];
		wchar_t cur = lower[i];
		bool bothDigit = (prev >= L'0' && prev <= L'9' && cur >= L'0' && cur <= L'9');
		bool bothAlpha = (prev >= L'a' && prev <= L'z' && cur >= L'a' && cur <= L'z');
		if (!bothDigit && !bothAlpha)
		{
			isRun = false;
			break;
		}
		int diff = (int)cur - (int)prev;
		if (diff == 0 || (diff != 1 && diff != -1 && !(bothDigit && ((prev == L'9' && cur == L'0') || (prev == L'0' && cur == L'9')))))
		{
			isRun = false;
			break;
		}
		int stepDir = (diff == 1 || (prev == L'9' && cur == L'0')) ? 1 : -1;
		if (runDir == 0) runDir = stepDir;
		else if (runDir != stepDir) { isRun = false; break; }
	}
	if (isRun)
		return true;

	// Reject short passwords consisting of a common weak word plus optional digits/symbols.
	if (lower.size() < 16)
	{
		std::wstring alphaCore;
		WStringGuard coreGuard(alphaCore);
		for (wchar_t ch : lower)
		{
			if (ch >= L'a' && ch <= L'z')
				alphaCore.push_back(ch);
		}
		static const wchar_t* const kCommonWeak[] = {
			L"password", L"passwrd", L"qwerty", L"asdfgh", L"zxcvbn",
			L"letmein", L"welcome", L"admin", L"iloveyou", L"monkey",
			L"dragon", L"master", L"secret", L"football", L"baseball",
			L"trustno", L"sunshine", L"princess", L"shadow", L"superman"
		};
		for (const wchar_t* w : kCommonWeak)
		{
			if (alphaCore == w || lower.find(w) == 0)
				return true;
		}
	}

	return false;
}

bool CreateVault(const std::wstring& path, const std::wstring& name, const std::wstring& password,
				 Vault* outVault, uint32_t tCost, uint32_t mCost, uint32_t lanes)
{
	if (IsWeakMasterPassword(password))
		return false;

	if (tCost < kMinArgon2TimeCost || tCost > kMaxArgon2TimeCost ||
		mCost < kMinArgon2MemoryCost || mCost > kMaxArgon2MemoryCost ||
		lanes < kMinArgon2Lanes || lanes > kMaxArgon2Lanes ||
		mCost < 8 * lanes)
	{
		return false;
	}

	Vault vault;
	vault.name = name;
	vault.tCost = tCost;
	vault.mCost = mCost;
	vault.lanes = lanes;
	vault.threads = lanes;

	// Generate random salt
	if (!GenerateRandomBytes(vault.salt, kArgon2SaltSize)) return false;

	// Derive key
	if (!DeriveKey(password, vault.salt, vault.tCost, vault.mCost,
					vault.lanes, vault.threads, vault.key))
		return false;

	// Serialize empty vault
	std::vector<uint8_t> plaintext;
	VecGuard ptGuard(plaintext);
	if (!SerializeVault(vault, plaintext))
	{
		SecureZeroMemory(vault.key, 32);
		return false;
	}
	MemLock ptLock(plaintext.data(), plaintext.size());

	// Write file
	if (!WriteVaultFile(path, vault, plaintext.data(), plaintext.size()))
	{
		SecureZeroMemory(vault.key, 32);
		return false;
	}

	if (!plaintext.empty())
		SecureZeroMemory(plaintext.data(), plaintext.size());

	if (outVault)
	{
		vault.unlocked = true;
		*outVault = std::move(vault);
	}
	else
	{
		SecureZeroMemory(vault.key, 32);
	}
	return true;
}

bool OpenVault(const std::wstring& path, const std::wstring& password, Vault& vault,
			   VaultProgressFn progress, void* progressCtx)
{
	// Open once with FILE_FLAG_OPEN_REPARSE_POINT so we validate and read the
	// same file object without TOCTOU reopens.
	HANDLE hFileRaw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
								  OPEN_EXISTING,
								  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN |
									  FILE_FLAG_OPEN_REPARSE_POINT,
								  nullptr);
	if (hFileRaw == INVALID_HANDLE_VALUE) return false;
	HandleGuard hFile(hFileRaw);
	if (!IsRegularNonReparseHandle(hFile))
		return false;

	LARGE_INTEGER fileSize;
	if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < 0)
		return false;

	if ((uint64_t)fileSize.QuadPart < kVaultHeaderSize) return false;

	// Progress covers reading the file, decrypting the payload and staging the
	// attachment segments.
	uint64_t totalWork = (uint64_t)fileSize.QuadPart;
	uint64_t doneWork = 0;
	auto report = [&](uint64_t delta)
	{
		doneWork += delta;
		if (progress) progress(progressCtx, doneWork, totalWork);
	};

	// Read header
	std::vector<uint8_t> header(kVaultHeaderSize);
	DWORD bytesRead = 0;
	if (!ReadFile(hFile, header.data(), kVaultHeaderSize, &bytesRead, nullptr)
		|| bytesRead != kVaultHeaderSize)
		return false;
	report(kVaultHeaderSize);

	// Verify magic
	if (memcmp(header.data(), kVaultMagic, 8) != 0)
		return false;

	// Read format version
	uint32_t formatVersion = (uint32_t)header[8] | ((uint32_t)header[9] << 8) |
		((uint32_t)header[10] << 16) | ((uint32_t)header[11] << 24);
	if (formatVersion < kMinSupportedFormatVersion || formatVersion > kVaultFormatVersion)
		return false;

	// Read payload size
	uint64_t payloadSize = 0;
	for (int i = 0; i < 8; i++)
		payloadSize |= (uint64_t)header[72 + i] << (i * 8);

	// The declared payload must be non-empty, bounded, and fit inside the file;
	// otherwise a corrupt or hostile header would trigger a huge pre-auth allocation.
	if (payloadSize == 0 ||
		payloadSize > kMaxMetadataPayloadSize ||
		payloadSize > (uint64_t)UINT32_MAX ||
		payloadSize > (uint64_t)fileSize.QuadPart - kVaultHeaderSize)
		return false;

	// The payload is counted twice: once when read and once when decrypted.
	totalWork = (uint64_t)fileSize.QuadPart + payloadSize;

	// Read into a single locked/guarded buffer and decrypt in place after key derivation.
	std::vector<uint8_t> payload((size_t)payloadSize);
	VecGuard payloadGuard(payload);
	MemLock payloadLock(payload.data(), payload.size());
	uint64_t offset = 0;
	const uint32_t chunkSize = 65536;
	while (offset < payloadSize)
	{
		uint32_t toRead = (uint32_t)std::min<uint64_t>(chunkSize, payloadSize - offset);
		if (!ReadFile(hFile, (char*)payload.data() + offset, toRead, &bytesRead, nullptr)
			|| bytesRead != toRead)
			return false;
		offset += toRead;
		report(toRead);
	}

	// Extract parameters
	memcpy(vault.salt, &header[12], 16);
	auto readU32 = [](const uint8_t* p) -> uint32_t {
		return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
			   ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
	};
	vault.tCost = readU32(&header[28]);
	vault.mCost = readU32(&header[32]);
	vault.lanes = readU32(&header[36]);
	vault.threads = readU32(&header[40]);

	// Reject out-of-range KDF parameters before deriving the key so a crafted
	// header cannot trigger a memory-exhaustion DoS or an invalid Argon2 call.
	if (vault.tCost < kMinArgon2TimeCost || vault.tCost > kMaxArgon2TimeCost ||
		vault.mCost < kMinArgon2MemoryCost || vault.mCost > kMaxArgon2MemoryCost ||
		vault.lanes < kMinArgon2Lanes || vault.lanes > kMaxArgon2Lanes ||
		vault.threads < kMinArgon2Threads || vault.threads > kMaxArgon2Threads ||
		vault.mCost < 8 * vault.lanes)
	{
		return false;
	}

	memcpy(vault.nonce, &header[44], 12);
	memcpy(vault.tag, &header[56], kGcmTagSize);

	// Derive key
	if (!DeriveKey(password, vault.salt, vault.tCost, vault.mCost,
					vault.lanes, vault.threads, vault.key))
		return false;

	// The tag is part of the header but was zeroed when the AAD was
	// authenticated, so authenticate against a copy with the tag cleared.
	std::vector<uint8_t> aad(header);
	memset(&aad[56], 0, kGcmTagSize);

	uint8_t metaKey[32] = {};
	KeyGuard metaKeyGuard(metaKey, sizeof(metaKey));
	const uint8_t* payloadKey = vault.key;
	if (formatVersion >= 8)
	{
		if (!DeriveMetadataKey(vault.key, vault.salt, vault.nonce, metaKey))
		{
			SecureZeroMemory(vault.key, 32);
			return false;
		}
		payloadKey = metaKey;
	}

	if (!GcmDecrypt(payloadKey, vault.nonce, aad.data(), kVaultHeaderSize,
					payload.data(), payloadSize, payload.data(), vault.tag))
	{
		SecureZeroMemory(vault.key, 32);
		return false;
	}
	vault.formatVersion = formatVersion;

	// Deserialize
	std::vector<AttachmentDirEntry> attDir;
	if (!DeserializeVault(payload.data(), payload.size(), formatVersion, vault, &attDir))
	{
		LockVault(vault);
		return false;
	}
	if (!payload.empty())
		SecureZeroMemory(payload.data(), payload.size());
	payload.clear();
	payload.shrink_to_fit();
	report(payloadSize);

	const uint64_t trailerSize = (uint64_t)fileSize.QuadPart - kVaultHeaderSize - payloadSize;

	// Read attachment segments (v7+)
	if (formatVersion >= 7)
	{
		// Pre-validate that the encrypted attachment directory exactly covers
		// the trailer with no duplicates, overlaps, truncation or extra bytes.
		uint64_t expectedTrailer = trailerSize;
		for (const auto& d : attDir)
		{
			if (d.chunked)
			{
				uint64_t entryBytes = 0;
				if (!ValidateChunkedLayout(d.chunkCount, d.chunkSize, d.plainSize,
										   expectedTrailer, entryBytes))
				{
					LockVault(vault);
					return false;
				}
				expectedTrailer -= entryBytes;
			}
			else
			{
				if (d.plainSize > expectedTrailer || d.plainSize > (uint64_t)SIZE_MAX)
				{
					LockVault(vault);
					return false;
				}
				expectedTrailer -= d.plainSize;
			}
		}
		if (expectedTrailer != 0)
		{
			LockVault(vault);
			return false;
		}

		// v7+: attachment layout comes from the encrypted directory and the
		// trailer holds only raw encrypted data (no counts, indices or sizes).
		if (!attDir.empty())
		{
			LARGE_INTEGER seekPos;
			seekPos.QuadPart = (LONGLONG)(kVaultHeaderSize + payloadSize);
			if (!SetFilePointerEx(hFile, seekPos, nullptr, 0))
			{
				LockVault(vault);
				return false;
			}

			std::vector<uint8_t> buffer(kStreamBufferSize);
			VecGuard bufferGuard(buffer);
			bool attOk = true;
			for (const auto& d : attDir)
			{
				if (d.entryIndex >= vault.entries.size())
				{
					attOk = false;
					break;
				}
				auto& entry = vault.entries[d.entryIndex];

				if (d.chunked)
				{
					std::wstring tempFile;
					HANDLE hStageRaw = INVALID_HANDLE_VALUE;
					HANDLE hLifeRaw = INVALID_HANDLE_VALUE;
					if (!CreatePrivateAttachmentStageFile(tempFile, hStageRaw, hLifeRaw))
					{
						attOk = false;
						break;
					}
					HandleGuard hStage(hStageRaw);
					HandleGuard hLife(hLifeRaw);

					bool ok = true;
					uint64_t totalChunkBytes = 0;
					for (uint64_t chunk = 0; chunk < d.chunkCount && ok; chunk++)
					{
						uint8_t recordHeader[kChunkRecordHeaderSize];
						if (!ReadFile(hFile, recordHeader, kChunkRecordHeaderSize, &bytesRead, nullptr) ||
							bytesRead != kChunkRecordHeaderSize)
						{
							ok = false;
							break;
						}
						uint32_t chunkLen = (uint32_t)recordHeader[28] |
							((uint32_t)recordHeader[29] << 8) |
							((uint32_t)recordHeader[30] << 16) |
							((uint32_t)recordHeader[31] << 24);
						if (chunkLen > d.chunkSize || chunkLen > d.plainSize - totalChunkBytes)
						{
							ok = false;
							break;
						}
						totalChunkBytes += chunkLen;
						DWORD written = 0;
						if (!WriteFile(hStage, recordHeader, kChunkRecordHeaderSize, &written, nullptr) ||
							written != kChunkRecordHeaderSize)
						{
							ok = false;
							break;
						}
						report(kChunkRecordHeaderSize);
						uint32_t left = chunkLen;
						while (left > 0 && ok)
						{
							DWORD toMove = (DWORD)std::min<uint32_t>(kStreamBufferSize, left);
							if (!ReadFile(hFile, buffer.data(), toMove, &bytesRead, nullptr) ||
								bytesRead != toMove)
							{
								ok = false;
								break;
							}
							if (!WriteFile(hStage, buffer.data(), toMove, &written, nullptr) ||
								written != toMove)
							{
								ok = false;
								break;
							}
							left -= toMove;
							report(toMove);
						}
					}
					if (ok && !FlushFileBuffers(hStage))
						ok = false;
					hStage.Reset();

					if (!ok || totalChunkBytes != d.plainSize)
					{
						DeleteFileW(tempFile.c_str());
						attOk = false;
						break;
					}

					auto storage = std::make_shared<AttachmentStorage>();
					storage->tempPath = std::move(tempFile);
					storage->lifetimeHandle = hLife.Release();
					storage->plainSize = d.plainSize;
					storage->chunkCount = d.chunkCount;
					storage->chunkSize = d.chunkSize;

					entry.fileStorage = storage;
					entry.fileSize = d.plainSize;
					entry.fileData.clear();
					memcpy(entry.fileNonce, d.nonce, kGcmNonceSize);
					memcpy(entry.fileTag, d.tag, kGcmTagSize);
					entry.hasAttachment = true;
					entry.usesDerivedKey = (formatVersion >= 8);
				}
				else
				{
					std::vector<uint8_t> attCt((size_t)d.plainSize);
					VecGuard attCtGuard(attCt);
					uint64_t attOff = 0;
					bool ok = true;
					while (attOff < d.plainSize)
					{
						uint32_t toRead = (uint32_t)std::min<uint64_t>(65536, d.plainSize - attOff);
						if (!ReadFile(hFile, (char*)attCt.data() + attOff, toRead, &bytesRead, nullptr) ||
							bytesRead != toRead)
						{
							ok = false;
							break;
						}
						attOff += toRead;
						report(toRead);
					}
					if (!ok)
					{
						attOk = false;
						break;
					}
					entry.fileData = std::move(attCt);
					memcpy(entry.fileNonce, d.nonce, kGcmNonceSize);
					memcpy(entry.fileTag, d.tag, kGcmTagSize);
					entry.hasAttachment = true;
					entry.usesDerivedKey = (formatVersion >= 8);
					entry.fileSize = d.plainSize;
				}
			}
			if (!attOk)
			{
				LockVault(vault);
				return false;
			}
		}
	}

	vault.unlocked = true;
	return true;
}

static bool UpgradeLegacyAttachments(Vault& vault)
{
	for (auto& e : vault.entries)
	{
		if (!e.hasAttachment || e.usesDerivedKey)
			continue;

		uint8_t newKey[32] = {};
		KeyGuard newKeyGuard(newKey, sizeof(newKey));
		if (!DeriveAttachmentKey(vault.key, vault.salt, e.fileId, newKey))
			return false;

		if (e.fileStorage)
		{
			HANDLE hIn = OpenAttachmentStageForRead(e.fileStorage->tempPath);
			if (hIn == INVALID_HANDLE_VALUE)
				return false;

			std::wstring newTemp;
			HANDLE hOut = INVALID_HANDLE_VALUE;
			HANDLE hLifeRaw = INVALID_HANDLE_VALUE;
			if (!CreatePrivateAttachmentStageFile(newTemp, hOut, hLifeRaw))
			{
				CloseHandle(hIn);
				return false;
			}
			HandleGuard hLife(hLifeRaw);

			const uint32_t chunkSize = e.fileStorage->chunkSize;
			const uint64_t chunkCount = e.fileStorage->chunkCount;
			const uint64_t plainSize = e.fileStorage->plainSize;
			std::vector<uint8_t> ctIn(chunkSize);
			std::vector<uint8_t> pt(chunkSize);
			std::vector<uint8_t> ctOut(chunkSize);
			MemLock ptLock(pt.data(), pt.size());
			bool ok = true;

			for (uint64_t chunk = 0; chunk < chunkCount && ok; ++chunk)
			{
				uint8_t recIn[kChunkRecordHeaderSize];
				DWORD got = 0;
				if (!ReadFile(hIn, recIn, kChunkRecordHeaderSize, &got, nullptr) ||
					got != kChunkRecordHeaderSize)
				{
					ok = false;
					break;
				}
				uint32_t chunkLen = (uint32_t)recIn[28] |
					((uint32_t)recIn[29] << 8) |
					((uint32_t)recIn[30] << 16) |
					((uint32_t)recIn[31] << 24);
				if (chunkLen > chunkSize)
				{
					ok = false;
					break;
				}
				uint32_t left = chunkLen;
				uint32_t pos = 0;
				while (left > 0)
				{
					if (!ReadFile(hIn, ctIn.data() + pos, left, &got, nullptr) || got != left)
					{
						ok = false;
						break;
					}
					pos += got;
					left -= got;
				}
				if (!ok) break;

				uint8_t aad[16 + 8];
				memcpy(aad, e.fileId, 16);
				for (int i = 0; i < 8; i++)
					aad[16 + i] = (uint8_t)(chunk >> (i * 8));

				if (!GcmDecrypt(vault.key, recIn, aad, sizeof(aad),
								ctIn.data(), chunkLen, pt.data(), recIn + kGcmNonceSize))
				{
					ok = false;
					break;
				}

				uint8_t newNonce[kGcmNonceSize];
				uint8_t newTag[kGcmTagSize];
				if (!GenerateRandomBytes(newNonce, kGcmNonceSize) ||
					!GcmEncrypt(newKey, newNonce, aad, sizeof(aad),
								pt.data(), chunkLen, ctOut.data(), newTag))
				{
					ok = false;
					break;
				}

				uint8_t recOut[kChunkRecordHeaderSize];
				memcpy(recOut, newNonce, kGcmNonceSize);
				memcpy(recOut + kGcmNonceSize, newTag, kGcmTagSize);
				recOut[28] = (uint8_t)(chunkLen);
				recOut[29] = (uint8_t)(chunkLen >> 8);
				recOut[30] = (uint8_t)(chunkLen >> 16);
				recOut[31] = (uint8_t)(chunkLen >> 24);

				DWORD written = 0;
				if (!WriteFile(hOut, recOut, kChunkRecordHeaderSize, &written, nullptr) ||
					written != kChunkRecordHeaderSize)
				{
					ok = false;
					break;
				}
				uint32_t off = 0;
				while (off < chunkLen)
				{
					DWORD toWrite = (DWORD)std::min<uint64_t>(kStreamBufferSize, chunkLen - off);
					if (!WriteFile(hOut, ctOut.data() + off, toWrite, &written, nullptr) ||
						written != toWrite)
					{
						ok = false;
						break;
					}
					off += toWrite;
				}
			}

			SecureZeroMemory(pt.data(), pt.size());
			SecureZeroMemory(ctIn.data(), ctIn.size());
			SecureZeroMemory(ctOut.data(), ctOut.size());
			CloseHandle(hIn);
			CloseHandle(hOut);

			if (!ok)
			{
				DeleteFileW(newTemp.c_str());
				return false;
			}

			auto newStorage = std::make_shared<AttachmentStorage>();
			newStorage->tempPath = std::move(newTemp);
			newStorage->lifetimeHandle = hLife.Release();
			newStorage->plainSize = plainSize;
			newStorage->chunkCount = chunkCount;
			newStorage->chunkSize = chunkSize;
			e.fileStorage = newStorage;
			e.usesDerivedKey = true;
		}
		else
		{
			std::vector<uint8_t> plain(e.fileData.size());
			MemLock ptLock(plain.data(), plain.size());
			if (!GcmDecrypt(vault.key, e.fileNonce, e.fileId, 16,
							e.fileData.data(), e.fileData.size(),
							plain.data(), e.fileTag))
			{
				SecureZeroMemory(plain.data(), plain.size());
				return false;
			}

			uint8_t newNonce[kGcmNonceSize];
			uint8_t newTag[kGcmTagSize];
			std::vector<uint8_t> newCt(plain.size());
			bool ok = GenerateRandomBytes(newNonce, kGcmNonceSize) &&
					  GcmEncrypt(newKey, newNonce, e.fileId, 16,
								 plain.data(), plain.size(), newCt.data(), newTag);
			SecureZeroMemory(plain.data(), plain.size());
			if (!ok)
			{
				SecureZeroMemory(newCt.data(), newCt.size());
				return false;
			}

			SecureZeroMemory(e.fileData.data(), e.fileData.size());
			e.fileData = std::move(newCt);
			memcpy(e.fileNonce, newNonce, kGcmNonceSize);
			memcpy(e.fileTag, newTag, kGcmTagSize);
			e.usesDerivedKey = true;
		}
	}
	return true;
}

bool SaveVault(const std::wstring& path, Vault& vault,
			   VaultProgressFn progress, void* progressCtx)
{
	if (!vault.unlocked) return false;

	// Upgrade any legacy (v2-v7 or raw-key) attachments to v8 per-attachment HKDF subkeys.
	if (!UpgradeLegacyAttachments(vault))
		return false;

	std::vector<uint8_t> plaintext;
	VecGuard ptGuard(plaintext);
	if (!SerializeVault(vault, plaintext))
		return false;
	MemLock plaintextLock(plaintext.data(), plaintext.size());
	bool result = WriteVaultFile(path, vault, plaintext.data(), plaintext.size(),
								 progress, progressCtx);

	// Clear plaintext
	if (!plaintext.empty())
		SecureZeroMemory(plaintext.data(), plaintext.size());
	plaintext.clear();
	plaintext.shrink_to_fit();

	if (result)
		vault.formatVersion = kVaultFormatVersion;

	return result;
}

static bool ReencryptAttachmentToKey(const VaultEntry& src,
									 const uint8_t oldKey[32],
									 const uint8_t newKey[32],
									 const uint8_t newFileId[16],
									 VaultEntry& dst)
{
	if (!newFileId)
		return false;
	if (src.fileStorage)
	{
		HANDLE hInRaw = OpenAttachmentStageForRead(src.fileStorage->tempPath);
		if (hInRaw == INVALID_HANDLE_VALUE)
			return false;
		HandleGuard hIn(hInRaw);

		std::wstring newTemp;
		HANDLE hOutRaw = INVALID_HANDLE_VALUE;
		HANDLE hLifeRaw = INVALID_HANDLE_VALUE;
		if (!CreatePrivateAttachmentStageFile(newTemp, hOutRaw, hLifeRaw))
			return false;
		HandleGuard hOut(hOutRaw);
		HandleGuard hLife(hLifeRaw);

		const uint32_t chunkSize = src.fileStorage->chunkSize;
		const uint64_t chunkCount = src.fileStorage->chunkCount;
		const uint64_t plainSize = src.fileStorage->plainSize;
		if (!ValidateChunkedShape(chunkCount, chunkSize, plainSize))
			return false;

		std::vector<uint8_t> ctIn(chunkSize);
		std::vector<uint8_t> pt(chunkSize);
		std::vector<uint8_t> ctOut(chunkSize);
		VecGuard ctInGuard(ctIn);
		VecGuard ptGuard(pt);
		VecGuard ctOutGuard(ctOut);
		MemLock ptLock(pt.data(), pt.size());
		bool ok = true;
		uint64_t totalPlain = 0;

		for (uint64_t chunk = 0; chunk < chunkCount && ok; ++chunk)
		{
			uint8_t recIn[kChunkRecordHeaderSize];
			DWORD got = 0;
			if (!ReadFile(hIn, recIn, kChunkRecordHeaderSize, &got, nullptr) ||
				got != kChunkRecordHeaderSize)
			{
				ok = false;
				break;
			}
			uint32_t chunkLen = (uint32_t)recIn[28] |
				((uint32_t)recIn[29] << 8) |
				((uint32_t)recIn[30] << 16) |
				((uint32_t)recIn[31] << 24);
			if (chunkLen > chunkSize || chunkLen > plainSize - totalPlain)
			{
				ok = false;
				break;
			}
			uint32_t left = chunkLen;
			uint32_t pos = 0;
			while (left > 0)
			{
				if (!ReadFile(hIn, ctIn.data() + pos, left, &got, nullptr) || got != left)
				{
					ok = false;
					break;
				}
				pos += got;
				left -= got;
			}
			if (!ok) break;

			uint8_t oldAad[16 + 8];
			uint8_t newAad[16 + 8];
			memcpy(oldAad, src.fileId, 16);
			memcpy(newAad, newFileId, 16);
			for (int i = 0; i < 8; i++)
			{
				uint8_t idxByte = (uint8_t)(chunk >> (i * 8));
				oldAad[16 + i] = idxByte;
				newAad[16 + i] = idxByte;
			}

			if (!GcmDecrypt(oldKey, recIn, oldAad, sizeof(oldAad),
							ctIn.data(), chunkLen, pt.data(), recIn + kGcmNonceSize))
			{
				ok = false;
				break;
			}

			uint8_t newNonce[kGcmNonceSize];
			uint8_t newTag[kGcmTagSize];
			if (!GenerateRandomBytes(newNonce, kGcmNonceSize) ||
				!GcmEncrypt(newKey, newNonce, newAad, sizeof(newAad),
							pt.data(), chunkLen, ctOut.data(), newTag))
			{
				ok = false;
				break;
			}

			uint8_t recOut[kChunkRecordHeaderSize];
			memcpy(recOut, newNonce, kGcmNonceSize);
			memcpy(recOut + kGcmNonceSize, newTag, kGcmTagSize);
			recOut[28] = (uint8_t)(chunkLen);
			recOut[29] = (uint8_t)(chunkLen >> 8);
			recOut[30] = (uint8_t)(chunkLen >> 16);
			recOut[31] = (uint8_t)(chunkLen >> 24);

			DWORD written = 0;
			if (!WriteFile(hOut, recOut, kChunkRecordHeaderSize, &written, nullptr) ||
				written != kChunkRecordHeaderSize)
			{
				ok = false;
				break;
			}
			uint32_t off = 0;
			while (off < chunkLen)
			{
				DWORD toWrite = (DWORD)std::min<uint64_t>(kStreamBufferSize, chunkLen - off);
				if (!WriteFile(hOut, ctOut.data() + off, toWrite, &written, nullptr) ||
					written != toWrite)
				{
					ok = false;
					break;
				}
				off += toWrite;
			}
			totalPlain += chunkLen;
		}

		if (ok && totalPlain != plainSize)
			ok = false;

		if (ok && !FlushFileBuffers(hOut))
			ok = false;
		hOut.Reset();

		if (!ok)
		{
			DeleteFileW(newTemp.c_str());
			return false;
		}

		auto newStorage = std::make_shared<AttachmentStorage>();
		newStorage->tempPath = std::move(newTemp);
		newStorage->lifetimeHandle = hLife.Release();
		newStorage->plainSize = plainSize;
		newStorage->chunkCount = chunkCount;
		newStorage->chunkSize = chunkSize;
		dst.fileStorage = newStorage;
		dst.fileData.clear();
		memcpy(dst.fileId, newFileId, 16);
		dst.usesDerivedKey = true;
		return true;
	}

	std::vector<uint8_t> plain(src.fileData.size());
	VecGuard plainGuard(plain);
	MemLock ptLock(plain.data(), plain.size());
	if (!GcmDecrypt(oldKey, src.fileNonce, src.fileId, 16,
					src.fileData.data(), src.fileData.size(),
					plain.data(), src.fileTag))
	{
		return false;
	}

	uint8_t newNonce[kGcmNonceSize];
	uint8_t newTag[kGcmTagSize];
	std::vector<uint8_t> newCt(plain.size());
	VecGuard newCtGuard(newCt);
	if (!GenerateRandomBytes(newNonce, kGcmNonceSize) ||
		!GcmEncrypt(newKey, newNonce, newFileId, 16,
					plain.data(), plain.size(), newCt.data(), newTag))
	{
		return false;
	}

	dst.fileStorage.reset();
	dst.fileData = std::move(newCt);
	memcpy(dst.fileNonce, newNonce, kGcmNonceSize);
	memcpy(dst.fileTag, newTag, kGcmTagSize);
	memcpy(dst.fileId, newFileId, 16);
	dst.usesDerivedKey = true;
	return true;
}

bool CloneAttachmentEntry(const Vault& vault, const VaultEntry& src, VaultEntry& dst)
{
	dst = src;
	if (!src.hasAttachment)
		return true;
	if (!vault.unlocked)
		return false;

	uint8_t newFileId[16] = {};
	bool nonZero = false;
	for (int attempt = 0; attempt < 8 && !nonZero; ++attempt)
	{
		if (!GenerateRandomBytes(newFileId, sizeof(newFileId)))
			return false;
		for (uint8_t b : newFileId)
		{
			if (b != 0) { nonZero = true; break; }
		}
	}
	if (!nonZero)
		return false;

	uint8_t oldDerivedKey[32] = {};
	KeyGuard oldDerivedGuard(oldDerivedKey, sizeof(oldDerivedKey));
	const uint8_t* oldAttKey = vault.key;
	if (src.usesDerivedKey)
	{
		if (!DeriveAttachmentKey(vault.key, vault.salt, src.fileId, oldDerivedKey))
			return false;
		oldAttKey = oldDerivedKey;
	}

	uint8_t newDerivedKey[32] = {};
	KeyGuard newDerivedGuard(newDerivedKey, sizeof(newDerivedKey));
	if (!DeriveAttachmentKey(vault.key, vault.salt, newFileId, newDerivedKey))
		return false;

	return ReencryptAttachmentToKey(src, oldAttKey, newDerivedKey, newFileId, dst);
}

bool ChangeVaultMasterPassword(const std::wstring& path, Vault& vault,
							   const std::wstring& currentPassword,
							   const std::wstring& newPassword,
							   std::wstring* outError,
							   VaultProgressFn progress,
							   void* progressCtx)
{
	auto fail = [&](const wchar_t* msg) -> bool {
		if (outError) *outError = msg;
		return false;
	};

	if (!vault.unlocked)
		return fail(L"No vault is currently open.");

	if (newPassword.size() < Vault::kMinMasterPasswordLength)
		return fail(L"New master password must be at least 12 characters.");
	if (IsWeakMasterPassword(newPassword))
		return fail(L"New master password is too weak. Avoid repeated characters, simple sequences, or common words.");

	// Verify current master password against the unlocked vault's derived key.
	uint8_t checkKey[32] = {};
	KeyGuard checkKeyGuard(checkKey, sizeof(checkKey));
	if (!DeriveKey(currentPassword, vault.salt, vault.tCost, vault.mCost,
				   vault.lanes, vault.threads, checkKey))
		return fail(L"Failed to verify the current master password.");

	uint8_t diff = 0;
	for (int i = 0; i < 32; ++i)
		diff |= (uint8_t)(checkKey[i] ^ vault.key[i]);
	if (diff != 0)
		return fail(L"Current master password is incorrect.");

	// Stage the new salt, derived master key, and re-encrypted attachments so
	// any failure leaves the open vault untouched.
	Vault staged;
	staged.name = vault.name;
	staged.folders = vault.folders;
	staged.folderTimestamps = vault.folderTimestamps;
	staged.passwordCategories = vault.passwordCategories;
	staged.noteCategories = vault.noteCategories;
	staged.cardCategories = vault.cardCategories;
	staged.tags = vault.tags;
	staged.tCost = (std::max)(vault.tCost, kMinArgon2TimeCost);
	staged.mCost = (std::max)(vault.mCost, kMinArgon2MemoryCost);
	staged.lanes = (std::max)(vault.lanes, kMinArgon2Lanes);
	staged.threads = (std::max)(vault.threads, kMinArgon2Threads);
	staged.formatVersion = kVaultFormatVersion;

	if (!GenerateRandomBytes(staged.salt, kArgon2SaltSize))
		return fail(L"Failed to generate a new salt.");

	if (!DeriveKey(newPassword, staged.salt, staged.tCost, staged.mCost,
				   staged.lanes, staged.threads, staged.key))
		return fail(L"Failed to derive a new encryption key.");

	ProtectVaultKey(staged);
	staged.unlocked = true;

	staged.entries.reserve(vault.entries.size());
	for (size_t i = 0; i < vault.entries.size(); ++i)
	{
		const auto& src = vault.entries[i];
		VaultEntry dst = src;
		if (src.hasAttachment)
		{
			uint8_t oldDerivedKey[32] = {};
			KeyGuard oldDerivedGuard(oldDerivedKey, sizeof(oldDerivedKey));
			const uint8_t* oldAttKey = vault.key;
			if (src.usesDerivedKey)
			{
				if (!DeriveAttachmentKey(vault.key, vault.salt, src.fileId, oldDerivedKey))
				{
					LockVault(staged);
					return fail(L"Failed to derive the existing attachment key.");
				}
				oldAttKey = oldDerivedKey;
			}

			uint8_t newDerivedKey[32] = {};
			KeyGuard newDerivedGuard(newDerivedKey, sizeof(newDerivedKey));
			if (!DeriveAttachmentKey(staged.key, staged.salt, src.fileId, newDerivedKey))
			{
				LockVault(staged);
				return fail(L"Failed to derive a new attachment key.");
			}

			if (!ReencryptAttachmentToKey(src, oldAttKey, newDerivedKey, src.fileId, dst))
			{
				LockVault(staged);
				return fail(L"Failed to re-encrypt vault attachments.");
			}
		}
		staged.entries.push_back(std::move(dst));
	}

	std::vector<uint8_t> plaintext;
	VecGuard ptGuard(plaintext);
	if (!SerializeVault(staged, plaintext))
	{
		LockVault(staged);
		return fail(L"Failed to serialize the vault.");
	}
	MemLock ptLock(plaintext.data(), plaintext.size());

	if (!WriteVaultFile(path, staged, plaintext.data(), plaintext.size(), progress, progressCtx))
	{
		LockVault(staged);
		return fail(L"Failed to write the updated vault file.");
	}

	// Commit staged credentials and re-encrypted attachments into the live vault.
	if (vault.keyLocked)
	{
		UnlockSecret(vault.key, sizeof(vault.key));
		vault.keyLocked = false;
	}
	memcpy(vault.salt, staged.salt, sizeof(vault.salt));
	memcpy(vault.key, staged.key, sizeof(vault.key));
	memcpy(vault.nonce, staged.nonce, sizeof(vault.nonce));
	vault.tCost = staged.tCost;
	vault.mCost = staged.mCost;
	vault.lanes = staged.lanes;
	vault.threads = staged.threads;
	vault.formatVersion = kVaultFormatVersion;
	ProtectVaultKey(vault);

	for (size_t i = 0; i < vault.entries.size(); ++i)
	{
		if (!vault.entries[i].hasAttachment) continue;
		auto& live = vault.entries[i];
		auto& next = staged.entries[i];
		if (!live.fileData.empty())
			SecureZeroMemory(live.fileData.data(), live.fileData.size());
		live.fileData = std::move(next.fileData);
		live.fileStorage = std::move(next.fileStorage);
		memcpy(live.fileNonce, next.fileNonce, sizeof(live.fileNonce));
		memcpy(live.fileTag, next.fileTag, sizeof(live.fileTag));
		live.usesDerivedKey = next.usesDerivedKey;
	}

	LockVault(staged);
	return true;
}
