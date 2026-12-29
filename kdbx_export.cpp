// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#include "kdbx_export.h"
#include "framework.h"
#include "argon2.h"

#include <bcrypt.h>
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace
{
// KDBX 4.1 format constants
const uint32_t kKdbxSig1 = 0x9AA2D903U;
const uint32_t kKdbxSig2 = 0xB54BFB67U;
const uint32_t kKdbxVersion41 = 0x00040001U;

// Outer header field IDs
const uint8_t kHdrEnd = 0;
const uint8_t kHdrCipherId = 2;
const uint8_t kHdrCompression = 3;
const uint8_t kHdrMasterSeed = 4;
const uint8_t kHdrEncryptionIv = 7;
const uint8_t kHdrKdfParameters = 11;

// Inner header field IDs
const uint8_t kInnerEnd = 0;
const uint8_t kInnerRandomStreamId = 1;
const uint8_t kInnerRandomStreamKey = 2;

// Inner random stream ID: ChaCha20 (RFC 7539)
const uint32_t kInnerStreamChaCha20 = 3;

// AES-256-CBC cipher UUID: 31C1F2E6-BF71-4350-BE58-05216AFC5AFF
const uint8_t kAes256CipherUuid[16] = {
	0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
	0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF
};

// Argon2id KDF UUID: 9E298B19-56DB-4773-B23D-FC3EC6F0A1E6
const uint8_t kArgon2idUuid[16] = {
	0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73,
	0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6
};

// Argon2id parameters matching the vault's OWASP-recommended baseline
const uint32_t kKdbxArgon2TimeCost = Vault::kMinArgon2TimeCost;      // 3 passes
const uint32_t kKdbxArgon2MemoryKiB = Vault::kMinArgon2MemoryCost;   // 65536 KiB (64 MiB)
const uint32_t kKdbxArgon2Parallelism = 4;                            // 4 lanes/threads
const uint32_t kKdbxArgon2Version = ARGON2_VERSION_13;               // 0x13

// HMAC-block stream chunk size (1 MiB, standard KeePass 2 default)
const size_t kHmacBlockSize = 1024 * 1024;

// Seconds between 0001-01-01T00:00:00Z and 1601-01-01T00:00:00Z (FILETIME epoch)
const int64_t kSecondsFrom0001To1601 = 50491123200LL;

struct ByteVecGuard
{
	std::vector<uint8_t>& buf;
	explicit ByteVecGuard(std::vector<uint8_t>& b) : buf(b) {}
	~ByteVecGuard()
	{
		if (!buf.empty())
			SecureZeroMemory(buf.data(), buf.size());
		buf.clear();
		buf.shrink_to_fit();
	}
};

struct RawBufGuard
{
	void* ptr;
	size_t len;
	RawBufGuard(void* p, size_t n) : ptr(p), len(n) {}
	~RawBufGuard()
	{
		if (ptr && len)
			SecureZeroMemory(ptr, len);
	}
};

struct StrGuard
{
	std::string& s;
	explicit StrGuard(std::string& str) : s(str) {}
	~StrGuard()
	{
		if (!s.empty())
			SecureZeroMemory(&s[0], s.size());
		s.clear();
		s.shrink_to_fit();
	}
};

void AppendU16LE(std::vector<uint8_t>& out, uint16_t v)
{
	out.push_back((uint8_t)(v & 0xFF));
	out.push_back((uint8_t)((v >> 8) & 0xFF));
}

void AppendU32LE(std::vector<uint8_t>& out, uint32_t v)
{
	out.push_back((uint8_t)(v & 0xFF));
	out.push_back((uint8_t)((v >> 8) & 0xFF));
	out.push_back((uint8_t)((v >> 16) & 0xFF));
	out.push_back((uint8_t)((v >> 24) & 0xFF));
}

void AppendU64LE(std::vector<uint8_t>& out, uint64_t v)
{
	for (int i = 0; i < 8; ++i)
		out.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
}

void AppendBytes(std::vector<uint8_t>& out, const uint8_t* data, size_t len)
{
	if (len > 0)
		out.insert(out.end(), data, data + len);
}

void AppendHeaderField(std::vector<uint8_t>& out, uint8_t id, const uint8_t* data, uint32_t len)
{
	out.push_back(id);
	AppendU32LE(out, len);
	AppendBytes(out, data, len);
}

void AppendVarDictItem(std::vector<uint8_t>& out, uint8_t type, const char* name,
					   const uint8_t* val, uint32_t valLen)
{
	uint32_t nameLen = (uint32_t)strlen(name);
	out.push_back(type);
	AppendU32LE(out, nameLen);
	AppendBytes(out, (const uint8_t*)name, nameLen);
	AppendU32LE(out, valLen);
	AppendBytes(out, val, valLen);
}

bool HashBuffer(LPCWSTR algId, const uint8_t* data, size_t len, uint8_t* out, ULONG outLen)
{
	BCRYPT_ALG_HANDLE hAlg = nullptr;
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0)))
		return false;

	BCRYPT_HASH_HANDLE hHash = nullptr;
	bool ok = false;
	if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)))
	{
		if (len <= (size_t)ULONG_MAX &&
			(len == 0 || BCRYPT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0))) &&
			BCRYPT_SUCCESS(BCryptFinishHash(hHash, out, outLen, 0)))
		{
			ok = true;
		}
		BCryptDestroyHash(hHash);
	}
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return ok;
}

bool Sha256(const uint8_t* data, size_t len, uint8_t out[32])
{
	return HashBuffer(BCRYPT_SHA256_ALGORITHM, data, len, out, 32);
}

bool Sha512(const uint8_t* data, size_t len, uint8_t out[64])
{
	return HashBuffer(BCRYPT_SHA512_ALGORITHM, data, len, out, 64);
}

bool HmacSha256(const uint8_t* key, size_t keyLen,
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

bool HmacSha256Block(const uint8_t blockKey[64], uint64_t blockIndex,
					 const uint8_t* data, uint32_t dataLen,
					 uint8_t out[32])
{
	BCRYPT_ALG_HANDLE hAlg = nullptr;
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
													nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
		return false;

	uint8_t prefix[12] = {};
	for (int i = 0; i < 8; ++i)
		prefix[i] = (uint8_t)((blockIndex >> (i * 8)) & 0xFF);
	prefix[8] = (uint8_t)(dataLen & 0xFF);
	prefix[9] = (uint8_t)((dataLen >> 8) & 0xFF);
	prefix[10] = (uint8_t)((dataLen >> 16) & 0xFF);
	prefix[11] = (uint8_t)((dataLen >> 24) & 0xFF);

	BCRYPT_HASH_HANDLE hHash = nullptr;
	bool ok = false;
	if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0,
										(PUCHAR)blockKey, 64, 0)))
	{
		if (BCRYPT_SUCCESS(BCryptHashData(hHash, prefix, sizeof(prefix), 0)) &&
			(dataLen == 0 || BCRYPT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, dataLen, 0))) &&
			BCRYPT_SUCCESS(BCryptFinishHash(hHash, out, 32, 0)))
		{
			ok = true;
		}
		BCryptDestroyHash(hHash);
	}
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return ok;
}

bool DeriveBlockHmacKey(const uint8_t hmacKey64[64], uint64_t blockIndex, uint8_t outKey[64])
{
	uint8_t buf[8 + 64] = {};
	RawBufGuard guard(buf, sizeof(buf));
	for (int i = 0; i < 8; ++i)
		buf[i] = (uint8_t)((blockIndex >> (i * 8)) & 0xFF);
	memcpy(buf + 8, hmacKey64, 64);
	return Sha512(buf, sizeof(buf), outKey);
}

bool Aes256CbcEncrypt(const uint8_t key[32], const uint8_t iv[16],
					  const std::vector<uint8_t>& plaintext,
					  std::vector<uint8_t>& outCiphertext)
{
	outCiphertext.clear();
	if (plaintext.size() > (size_t)ULONG_MAX - 16)
		return false;

	BCRYPT_ALG_HANDLE hAlg = nullptr;
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0)))
		return false;

	BCRYPT_KEY_HANDLE hKey = nullptr;
	bool ok = false;

	if (BCRYPT_SUCCESS(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
										 (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
										 sizeof(BCRYPT_CHAIN_MODE_CBC), 0)) &&
		BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
												  (PUCHAR)key, 32, 0)))
	{
		uint8_t ivCopy[16] = {};
		RawBufGuard ivGuard(ivCopy, sizeof(ivCopy));
		memcpy(ivCopy, iv, 16);

		ULONG cipherLen = 0;
		if (BCRYPT_SUCCESS(BCryptEncrypt(hKey,
										 plaintext.empty() ? nullptr : (PUCHAR)plaintext.data(),
										 (ULONG)plaintext.size(),
										 nullptr,
										 ivCopy, sizeof(ivCopy),
										 nullptr, 0,
										 &cipherLen,
										 BCRYPT_BLOCK_PADDING)))
		{
			outCiphertext.resize(cipherLen);
			memcpy(ivCopy, iv, 16);
			ULONG written = 0;
			if (BCRYPT_SUCCESS(BCryptEncrypt(hKey,
											 plaintext.empty() ? nullptr : (PUCHAR)plaintext.data(),
											 (ULONG)plaintext.size(),
											 nullptr,
											 ivCopy, sizeof(ivCopy),
											 outCiphertext.data(), cipherLen,
											 &written,
											 BCRYPT_BLOCK_PADDING)))
			{
				outCiphertext.resize(written);
				ok = true;
			}
		}
		BCryptDestroyKey(hKey);
	}

	BCryptCloseAlgorithmProvider(hAlg, 0);
	if (!ok)
		outCiphertext.clear();
	return ok;
}

// RFC 7539 ChaCha20 stream cipher used for KDBX 4.1 InnerRandomStream (ID = 3)
class ChaCha20Stream
{
public:
	void InitFromKdbxKey(const uint8_t key32[32], const uint8_t nonce12[12])
	{
		m_state[0] = 0x61707865U;
		m_state[1] = 0x3320646EU;
		m_state[2] = 0x79622D32U;
		m_state[3] = 0x6B206574U;
		for (int i = 0; i < 8; ++i)
			m_state[4 + i] = LoadU32LE(key32 + i * 4);
		m_state[12] = 0;
		for (int i = 0; i < 3; ++i)
			m_state[13 + i] = LoadU32LE(nonce12 + i * 4);
		m_bufPos = 64;
	}

	~ChaCha20Stream()
	{
		SecureZeroMemory(m_state, sizeof(m_state));
		SecureZeroMemory(m_block, sizeof(m_block));
	}

	void XorBytes(uint8_t* data, size_t len)
	{
		for (size_t i = 0; i < len; ++i)
		{
			if (m_bufPos >= 64)
				GenerateBlock();
			data[i] ^= m_block[m_bufPos++];
		}
	}

private:
	static uint32_t LoadU32LE(const uint8_t* p)
	{
		return (uint32_t)p[0] |
			   ((uint32_t)p[1] << 8) |
			   ((uint32_t)p[2] << 16) |
			   ((uint32_t)p[3] << 24);
	}

	static void StoreU32LE(uint8_t* p, uint32_t v)
	{
		p[0] = (uint8_t)(v & 0xFF);
		p[1] = (uint8_t)((v >> 8) & 0xFF);
		p[2] = (uint8_t)((v >> 16) & 0xFF);
		p[3] = (uint8_t)((v >> 24) & 0xFF);
	}

	static uint32_t RotL(uint32_t v, int n)
	{
		return (v << n) | (v >> (32 - n));
	}

	static void QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d)
	{
		a += b; d ^= a; d = RotL(d, 16);
		c += d; b ^= c; b = RotL(b, 12);
		a += b; d ^= a; d = RotL(d, 8);
		c += d; b ^= c; b = RotL(b, 7);
	}

	void GenerateBlock()
	{
		uint32_t x[16];
		memcpy(x, m_state, sizeof(x));

		for (int i = 0; i < 10; ++i)
		{
			QuarterRound(x[0], x[4], x[8], x[12]);
			QuarterRound(x[1], x[5], x[9], x[13]);
			QuarterRound(x[2], x[6], x[10], x[14]);
			QuarterRound(x[3], x[7], x[11], x[15]);
			QuarterRound(x[0], x[5], x[10], x[15]);
			QuarterRound(x[1], x[6], x[11], x[12]);
			QuarterRound(x[2], x[7], x[8], x[13]);
			QuarterRound(x[3], x[4], x[9], x[14]);
		}

		for (int i = 0; i < 16; ++i)
			StoreU32LE(m_block + i * 4, x[i] + m_state[i]);

		SecureZeroMemory(x, sizeof(x));
		++m_state[12];
		m_bufPos = 0;
	}

	uint32_t m_state[16] = {};
	uint8_t m_block[64] = {};
	size_t m_bufPos = 64;
};

std::string Base64Encode(const uint8_t* data, size_t len)
{
	static const char kTable[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string out;
	out.reserve(((len + 2) / 3) * 4);

	for (size_t i = 0; i < len; i += 3)
	{
		uint32_t n = ((uint32_t)data[i]) << 16;
		if (i + 1 < len) n |= ((uint32_t)data[i + 1]) << 8;
		if (i + 2 < len) n |= (uint32_t)data[i + 2];

		out.push_back(kTable[(n >> 18) & 0x3F]);
		out.push_back(kTable[(n >> 12) & 0x3F]);
		out.push_back((i + 1 < len) ? kTable[(n >> 6) & 0x3F] : '=');
		out.push_back((i + 2 < len) ? kTable[n & 0x3F] : '=');
	}
	return out;
}

std::string EncodeKdbxTimestamp(uint64_t fileTimeUtc)
{
	int64_t seconds = (int64_t)(fileTimeUtc / 10000000ULL) + kSecondsFrom0001To1601;
	uint8_t le[8] = {};
	for (int i = 0; i < 8; ++i)
		le[i] = (uint8_t)(((uint64_t)seconds >> (i * 8)) & 0xFF);
	return Base64Encode(le, sizeof(le));
}

bool GenerateUuidBase64(std::string& out)
{
	uint8_t uuid[16] = {};
	if (!GenerateRandomBytes(uuid, sizeof(uuid)))
		return false;
	out = Base64Encode(uuid, sizeof(uuid));
	return true;
}

std::string XmlEscapeUtf8(const std::string& utf8)
{
	std::string out;
	out.reserve(utf8.size());
	for (size_t i = 0; i < utf8.size(); ++i)
	{
		unsigned char c = (unsigned char)utf8[i];
		if (c == '\r')
		{
			if (i + 1 < utf8.size() && utf8[i + 1] == '\n')
				++i;
			out += '\n';
		}
		else if (c == '&') out += "&amp;";
		else if (c == '<') out += "&lt;";
		else if (c == '>') out += "&gt;";
		else if (c == '"') out += "&quot;";
		else if (c == '\'') out += "&apos;";
		else if (c == '\t' || c == '\n' || c >= 0x20)
			out += (char)c;
	}
	return out;
}

std::wstring StripLineBreaksLocal(const std::wstring& s)
{
	std::wstring out;
	out.reserve(s.size());
	for (size_t i = 0; i < s.size(); ++i)
	{
		wchar_t c = s[i];
		if (c == L'\r')
		{
			if (i + 1 < s.size() && s[i + 1] == L'\n')
				++i;
			out += L' ';
		}
		else if (c == L'\n')
		{
			out += L' ';
		}
		else
		{
			out += c;
		}
	}
	return out;
}

void AppendXmlStringField(std::string& xml,
						  const char* key,
						  const std::wstring& value,
						  bool protect,
						  ChaCha20Stream& stream)
{
	std::string utf8 = WideToUtf8(value);
	StrGuard utf8Guard(utf8);

	xml += "<String><Key>";
	xml += key;
	xml += "</Key>";

	if (protect)
	{
		xml += "<Value Protected=\"True\">";
		if (!utf8.empty())
		{
			std::vector<uint8_t> bytes(utf8.begin(), utf8.end());
			ByteVecGuard bytesGuard(bytes);
			stream.XorBytes(bytes.data(), bytes.size());
			std::string b64 = Base64Encode(bytes.data(), bytes.size());
			StrGuard b64Guard(b64);
			xml += b64;
		}
		xml += "</Value>";
	}
	else
	{
		std::string escaped = XmlEscapeUtf8(utf8);
		StrGuard escapedGuard(escaped);
		xml += "<Value>";
		xml += escaped;
		xml += "</Value>";
	}

	xml += "</String>\n";
}

void AppendXmlTimes(std::string& xml, uint64_t createdAt, uint64_t modifiedAt, uint64_t nowFt)
{
	uint64_t c = createdAt ? createdAt : (modifiedAt ? modifiedAt : nowFt);
	uint64_t m = modifiedAt ? modifiedAt : c;
	std::string cB64 = EncodeKdbxTimestamp(c);
	std::string mB64 = EncodeKdbxTimestamp(m);

	xml += "<Times>"
		   "<CreationTime>" + cB64 + "</CreationTime>"
		   "<LastModificationTime>" + mB64 + "</LastModificationTime>"
		   "<LastAccessTime>" + mB64 + "</LastAccessTime>"
		   "<ExpiryTime>" + mB64 + "</ExpiryTime>"
		   "<Expires>False</Expires>"
		   "<UsageCount>0</UsageCount>"
		   "<LocationChanged>" + cB64 + "</LocationChanged>"
		   "</Times>\n";
}

bool AppendXmlEntry(std::string& xml,
					const VaultEntry& e,
					uint8_t entryType,
					uint64_t nowFt,
					ChaCha20Stream& stream)
{
	std::string uuid;
	if (!GenerateUuidBase64(uuid))
		return false;

	int iconId = 0; // Key icon for passwords
	if (entryType == 1) iconId = 7;       // Note icon
	else if (entryType == 3) iconId = 66; // Credit card icon

	xml += "<Entry>\n";
	xml += "<UUID>" + uuid + "</UUID>\n";
	xml += "<IconID>" + std::to_string(iconId) + "</IconID>\n";
	AppendXmlTimes(xml, e.createdAt, e.modifiedAt, nowFt);

	std::wstring title = StripLineBreaksLocal(e.title);
	std::wstring category = StripLineBreaksLocal(e.category);
	std::wstring lastUpdated = FormatVaultTimestamp(e.modifiedAt);
	RawBufGuard titleGuard(title.empty() ? nullptr : &title[0], title.size() * sizeof(wchar_t));
	RawBufGuard catGuard(category.empty() ? nullptr : &category[0], category.size() * sizeof(wchar_t));
	RawBufGuard luGuard(lastUpdated.empty() ? nullptr : &lastUpdated[0], lastUpdated.size() * sizeof(wchar_t));

	// Match the exact fields exported for each category in CSV exports.
	AppendXmlStringField(xml, "Title", title, false, stream);
	if (entryType == 1)
	{
		// Notes CSV: Title;Notes;Category;LastUpdated
		AppendXmlStringField(xml, "Notes", e.note, false, stream);
		AppendXmlStringField(xml, "Category", category, false, stream);
		AppendXmlStringField(xml, "LastUpdated", lastUpdated, false, stream);
	}
	else if (entryType == 3)
	{
		// Credit Cards CSV: Title;CardNumber;CardholderName;Expiration;CVV;Notes;Category;LastUpdatedAt
		std::wstring cardNum = StripLineBreaksLocal(e.cardNumber);
		std::wstring cardHolder = StripLineBreaksLocal(e.cardholderName);
		std::wstring cardExp = StripLineBreaksLocal(e.cardExpiration);
		std::wstring cardCvv = StripLineBreaksLocal(e.cardCvv);
		RawBufGuard numGuard(cardNum.empty() ? nullptr : &cardNum[0], cardNum.size() * sizeof(wchar_t));
		RawBufGuard holderGuard(cardHolder.empty() ? nullptr : &cardHolder[0], cardHolder.size() * sizeof(wchar_t));
		RawBufGuard expGuard(cardExp.empty() ? nullptr : &cardExp[0], cardExp.size() * sizeof(wchar_t));
		RawBufGuard cvvGuard(cardCvv.empty() ? nullptr : &cardCvv[0], cardCvv.size() * sizeof(wchar_t));

		AppendXmlStringField(xml, "CardNumber", cardNum, true, stream);
		AppendXmlStringField(xml, "CardholderName", cardHolder, false, stream);
		AppendXmlStringField(xml, "Expiration", cardExp, false, stream);
		AppendXmlStringField(xml, "CVV", cardCvv, true, stream);
		AppendXmlStringField(xml, "Notes", e.note, false, stream);
		AppendXmlStringField(xml, "Category", category, false, stream);
		AppendXmlStringField(xml, "LastUpdatedAt", lastUpdated, false, stream);
	}
	else
	{
		// Passwords CSV: Title;Username;Password;URL;Notes;Category;LastUpdated
		std::wstring user = StripLineBreaksLocal(e.username);
		std::wstring url = StripLineBreaksLocal(e.url);
		RawBufGuard userGuard(user.empty() ? nullptr : &user[0], user.size() * sizeof(wchar_t));
		RawBufGuard urlGuard(url.empty() ? nullptr : &url[0], url.size() * sizeof(wchar_t));

		AppendXmlStringField(xml, "UserName", user, false, stream);
		AppendXmlStringField(xml, "Password", e.password, true, stream);
		AppendXmlStringField(xml, "URL", url, false, stream);
		AppendXmlStringField(xml, "Notes", e.note, false, stream);
		AppendXmlStringField(xml, "Category", category, false, stream);
		AppendXmlStringField(xml, "LastUpdated", lastUpdated, false, stream);
	}

	xml += "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation></AutoType>\n";
	xml += "<History />\n";
	xml += "</Entry>\n";
	return true;
}

bool WriteAllBytes(HANDLE hFile, const uint8_t* data, size_t size)
{
	size_t offset = 0;
	while (offset < size)
	{
		DWORD chunk = (DWORD)std::min<size_t>(64 * 1024, size - offset);
		DWORD written = 0;
		if (!WriteFile(hFile, data + offset, chunk, &written, nullptr) || written != chunk)
			return false;
		offset += written;
	}
	return true;
}

const wchar_t* CategoryLabel(uint8_t entryType)
{
	if (entryType == 1) return L"Notes";
	if (entryType == 3) return L"Credit Cards";
	return L"Passwords";
}

} // namespace

bool BuildKdbxV41(const Vault& vault,
				  uint8_t entryType,
				  const std::wstring& password,
				  std::vector<uint8_t>& outFile,
				  size_t& outEntryCount,
				  std::wstring& outError)
{
	outFile.clear();
	outEntryCount = 0;
	outError.clear();

	if (entryType != 0 && entryType != 1 && entryType != 3)
	{
		outError = L"Unsupported export category.";
		return false;
	}
	if (password.size() < Vault::kMinMasterPasswordLength)
	{
		outError = L"KDBX password must be at least 12 characters.";
		return false;
	}

	uint8_t masterSeed[32] = {};
	uint8_t encryptionIv[16] = {};
	uint8_t kdfSalt[32] = {};
	uint8_t innerStreamKey[32] = {};
	RawBufGuard seedGuard(masterSeed, sizeof(masterSeed));
	RawBufGuard ivGuard(encryptionIv, sizeof(encryptionIv));
	RawBufGuard saltGuard(kdfSalt, sizeof(kdfSalt));
	RawBufGuard innerKeyGuard(innerStreamKey, sizeof(innerStreamKey));

	if (!GenerateRandomBytes(masterSeed, sizeof(masterSeed)) ||
		!GenerateRandomBytes(encryptionIv, sizeof(encryptionIv)) ||
		!GenerateRandomBytes(kdfSalt, sizeof(kdfSalt)) ||
		!GenerateRandomBytes(innerStreamKey, sizeof(innerStreamKey)))
	{
		outError = L"Failed to generate cryptographic random bytes.";
		return false;
	}

	// Composite key = SHA-256(SHA-256(UTF-8 password)) per KDBX 4 specification.
	std::string passUtf8 = WideToUtf8(password);
	StrGuard passGuard(passUtf8);
	uint8_t passHash[32] = {};
	uint8_t compositeKey[32] = {};
	RawBufGuard passHashGuard(passHash, sizeof(passHash));
	RawBufGuard compGuard(compositeKey, sizeof(compositeKey));

	if (!Sha256((const uint8_t*)passUtf8.data(), passUtf8.size(), passHash) ||
		!Sha256(passHash, sizeof(passHash), compositeKey))
	{
		outError = L"Failed to compute KDBX composite key.";
		return false;
	}

	// Argon2id key derivation (v1.3, 64 MiB, 3 iterations, parallelism 4).
	uint8_t transformedKey[32] = {};
	RawBufGuard tkGuard(transformedKey, sizeof(transformedKey));

	argon2_context ctx = {};
	ctx.out = transformedKey;
	ctx.outlen = sizeof(transformedKey);
	ctx.pwd = compositeKey;
	ctx.pwdlen = sizeof(compositeKey);
	ctx.salt = kdfSalt;
	ctx.saltlen = sizeof(kdfSalt);
	ctx.t_cost = kKdbxArgon2TimeCost;
	ctx.m_cost = kKdbxArgon2MemoryKiB;
	ctx.lanes = kKdbxArgon2Parallelism;
	ctx.threads = kKdbxArgon2Parallelism;
	ctx.version = kKdbxArgon2Version;
	ctx.flags = ARGON2_DEFAULT_FLAGS;

	if (argon2_ctx(&ctx, Argon2_id) != ARGON2_OK)
	{
		outError = L"Argon2id key derivation failed.";
		return false;
	}

	// Derive AES-256 master key and 64-byte HMAC key.
	uint8_t masterMaterial[65] = {};
	RawBufGuard matGuard(masterMaterial, sizeof(masterMaterial));
	memcpy(masterMaterial, masterSeed, 32);
	memcpy(masterMaterial + 32, transformedKey, 32);
	masterMaterial[64] = 0x01;

	uint8_t masterKey[32] = {};
	uint8_t hmacKey64[64] = {};
	RawBufGuard mkGuard(masterKey, sizeof(masterKey));
	RawBufGuard hkGuard(hmacKey64, sizeof(hmacKey64));

	if (!Sha256(masterMaterial, 64, masterKey) ||
		!Sha512(masterMaterial, 65, hmacKey64))
	{
		outError = L"Failed to derive KDBX encryption keys.";
		return false;
	}

	// Build KDF parameters VariantDictionary (v1.0).
	std::vector<uint8_t> kdfDict;
	AppendU16LE(kdfDict, 0x0100);
	AppendVarDictItem(kdfDict, 0x42, "$UUID", kArgon2idUuid, sizeof(kArgon2idUuid));
	AppendVarDictItem(kdfDict, 0x42, "S", kdfSalt, sizeof(kdfSalt));
	uint8_t pBytes[4] = {};
	uint8_t vBytes[4] = {};
	uint8_t mBytes[8] = {};
	uint8_t iBytes[8] = {};
	uint64_t memBytes = (uint64_t)kKdbxArgon2MemoryKiB * 1024ULL;
	uint64_t iterCount = (uint64_t)kKdbxArgon2TimeCost;
	for (int i = 0; i < 4; ++i)
	{
		pBytes[i] = (uint8_t)((kKdbxArgon2Parallelism >> (i * 8)) & 0xFF);
		vBytes[i] = (uint8_t)((kKdbxArgon2Version >> (i * 8)) & 0xFF);
	}
	for (int i = 0; i < 8; ++i)
	{
		mBytes[i] = (uint8_t)((memBytes >> (i * 8)) & 0xFF);
		iBytes[i] = (uint8_t)((iterCount >> (i * 8)) & 0xFF);
	}
	AppendVarDictItem(kdfDict, 0x04, "P", pBytes, sizeof(pBytes));
	AppendVarDictItem(kdfDict, 0x05, "M", mBytes, sizeof(mBytes));
	AppendVarDictItem(kdfDict, 0x05, "I", iBytes, sizeof(iBytes));
	AppendVarDictItem(kdfDict, 0x04, "V", vBytes, sizeof(vBytes));
	kdfDict.push_back(0x00);

	// Build KDBX 4.1 outer header.
	std::vector<uint8_t> outerHeader;
	AppendU32LE(outerHeader, kKdbxSig1);
	AppendU32LE(outerHeader, kKdbxSig2);
	AppendU32LE(outerHeader, kKdbxVersion41);
	AppendHeaderField(outerHeader, kHdrCipherId, kAes256CipherUuid, sizeof(kAes256CipherUuid));
	uint8_t compressionNone[4] = { 0, 0, 0, 0 }; // Uncompressed (valid per KDBX 4.1 spec)
	AppendHeaderField(outerHeader, kHdrCompression, compressionNone, sizeof(compressionNone));
	AppendHeaderField(outerHeader, kHdrMasterSeed, masterSeed, sizeof(masterSeed));
	AppendHeaderField(outerHeader, kHdrEncryptionIv, encryptionIv, sizeof(encryptionIv));
	AppendHeaderField(outerHeader, kHdrKdfParameters, kdfDict.data(), (uint32_t)kdfDict.size());
	const uint8_t endMarker[4] = { 0x0D, 0x0A, 0x0D, 0x0A };
	AppendHeaderField(outerHeader, kHdrEnd, endMarker, sizeof(endMarker));

	// Compute outer header SHA-256 hash and HMAC-SHA256.
	uint8_t headerHash[32] = {};
	uint8_t headerHmacKey[64] = {};
	uint8_t headerHmac[32] = {};
	RawBufGuard hhkGuard(headerHmacKey, sizeof(headerHmacKey));
	if (!Sha256(outerHeader.data(), outerHeader.size(), headerHash) ||
		!DeriveBlockHmacKey(hmacKey64, UINT64_MAX, headerHmacKey) ||
		!HmacSha256(headerHmacKey, sizeof(headerHmacKey),
					outerHeader.data(), outerHeader.size(), headerHmac))
	{
		outError = L"Failed to authenticate KDBX outer header.";
		return false;
	}

	// Initialize ChaCha20 inner random stream from SHA-512(innerStreamKey).
	uint8_t streamHash[64] = {};
	RawBufGuard shGuard(streamHash, sizeof(streamHash));
	if (!Sha512(innerStreamKey, sizeof(innerStreamKey), streamHash))
	{
		outError = L"Failed to initialize inner random stream.";
		return false;
	}
	ChaCha20Stream stream;
	stream.InitFromKdbxKey(streamHash, streamHash + 32);

	// Build inner header.
	std::vector<uint8_t> plaintext;
	ByteVecGuard plainGuard(plaintext);
	uint8_t streamIdBytes[4] = {};
	for (int i = 0; i < 4; ++i)
		streamIdBytes[i] = (uint8_t)((kInnerStreamChaCha20 >> (i * 8)) & 0xFF);
	AppendHeaderField(plaintext, kInnerRandomStreamId, streamIdBytes, sizeof(streamIdBytes));
	AppendHeaderField(plaintext, kInnerRandomStreamKey, innerStreamKey, sizeof(innerStreamKey));
	AppendHeaderField(plaintext, kInnerEnd, nullptr, 0);

	// Group matching entries by Category (empty category stays in root group).
	std::vector<const VaultEntry*> rootEntries;
	std::map<std::wstring, std::vector<const VaultEntry*>> categorized;
	size_t count = 0;
	for (const auto& e : vault.entries)
	{
		if (e.type != entryType)
			continue;
		++count;
		std::wstring cat = StripLineBreaksLocal(e.category);
		if (cat.empty())
			rootEntries.push_back(&e);
		else
			categorized[cat].push_back(&e);
	}

	uint64_t nowFt = CurrentFileTimeUint64();
	std::string nowB64 = EncodeKdbxTimestamp(nowFt);
	std::string rootUuid;
	if (!GenerateUuidBase64(rootUuid))
	{
		outError = L"Failed to generate root group UUID.";
		return false;
	}

	std::wstring dbNameWide = (vault.name.empty() ? L"MCSN Vault" : vault.name) +
							  L" - " + CategoryLabel(entryType);
	std::string dbNameEsc = XmlEscapeUtf8(WideToUtf8(dbNameWide));

	std::string xml;
	StrGuard xmlGuard(xml);
	xml.reserve(4096 + count * 512);
	xml += "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n"
		   "<KeePassFile>\n"
		   "<Meta>\n"
		   "<Generator>MCSN Vault v.03</Generator>\n"
		   "<DatabaseName>" + dbNameEsc + "</DatabaseName>\n"
		   "<DatabaseNameChanged>" + nowB64 + "</DatabaseNameChanged>\n"
		   "<DatabaseDescription>Exported from MCSN Vault v.03</DatabaseDescription>\n"
		   "<DatabaseDescriptionChanged>" + nowB64 + "</DatabaseDescriptionChanged>\n"
		   "<RecycleBinEnabled>True</RecycleBinEnabled>\n"
		   "<MemoryProtection>\n"
		   "<ProtectTitle>False</ProtectTitle>\n"
		   "<ProtectUserName>False</ProtectUserName>\n"
		   "<ProtectPassword>True</ProtectPassword>\n"
		   "<ProtectURL>False</ProtectURL>\n"
		   "<ProtectNotes>False</ProtectNotes>\n"
		   "</MemoryProtection>\n"
		   "<SettingsChanged>" + nowB64 + "</SettingsChanged>\n"
		   "</Meta>\n"
		   "<Root>\n"
		   "<Group>\n"
		   "<UUID>" + rootUuid + "</UUID>\n"
		   "<Name>" + dbNameEsc + "</Name>\n"
		   "<IconID>49</IconID>\n";
	AppendXmlTimes(xml, nowFt, nowFt, nowFt);
	xml += "<IsExpanded>True</IsExpanded>\n";

	for (const VaultEntry* e : rootEntries)
	{
		if (!AppendXmlEntry(xml, *e, entryType, nowFt, stream))
		{
			outError = L"Failed to generate entry UUID.";
			return false;
		}
	}

	for (const auto& kv : categorized)
	{
		std::string grpUuid;
		if (!GenerateUuidBase64(grpUuid))
		{
			outError = L"Failed to generate category group UUID.";
			return false;
		}
		std::string grpNameEsc = XmlEscapeUtf8(WideToUtf8(kv.first));
		xml += "<Group>\n"
			   "<UUID>" + grpUuid + "</UUID>\n"
			   "<Name>" + grpNameEsc + "</Name>\n"
			   "<IconID>48</IconID>\n";
		AppendXmlTimes(xml, nowFt, nowFt, nowFt);
		xml += "<IsExpanded>True</IsExpanded>\n";

		for (const VaultEntry* e : kv.second)
		{
			if (!AppendXmlEntry(xml, *e, entryType, nowFt, stream))
			{
				outError = L"Failed to generate entry UUID.";
				return false;
			}
		}
		xml += "</Group>\n";
	}

	xml += "</Group>\n<DeletedObjects />\n</Root>\n</KeePassFile>\n";
	AppendBytes(plaintext, (const uint8_t*)xml.data(), xml.size());

	// Encrypt (inner header + XML) with AES-256-CBC + PKCS#7 padding.
	std::vector<uint8_t> ciphertext;
	if (!Aes256CbcEncrypt(masterKey, encryptionIv, plaintext, ciphertext))
	{
		outError = L"AES-256 encryption failed.";
		return false;
	}

	// Assemble final file: outerHeader || headerHash || headerHmac || HMAC-block stream.
	outFile.reserve(outerHeader.size() + 64 + ciphertext.size() + 256);
	AppendBytes(outFile, outerHeader.data(), outerHeader.size());
	AppendBytes(outFile, headerHash, sizeof(headerHash));
	AppendBytes(outFile, headerHmac, sizeof(headerHmac));

	uint64_t blockIndex = 0;
	size_t offset = 0;
	uint8_t blockKey[64] = {};
	uint8_t blockHmac[32] = {};
	RawBufGuard bkGuard(blockKey, sizeof(blockKey));

	while (offset < ciphertext.size())
	{
		uint32_t blockLen = (uint32_t)std::min<size_t>(kHmacBlockSize, ciphertext.size() - offset);
		if (!DeriveBlockHmacKey(hmacKey64, blockIndex, blockKey) ||
			!HmacSha256Block(blockKey, blockIndex, ciphertext.data() + offset, blockLen, blockHmac))
		{
			outFile.clear();
			outError = L"Failed to compute HMAC block integrity tag.";
			return false;
		}
		AppendBytes(outFile, blockHmac, sizeof(blockHmac));
		AppendU32LE(outFile, blockLen);
		AppendBytes(outFile, ciphertext.data() + offset, blockLen);
		offset += blockLen;
		++blockIndex;
	}

	// Terminating zero-length HMAC block.
	if (!DeriveBlockHmacKey(hmacKey64, blockIndex, blockKey) ||
		!HmacSha256Block(blockKey, blockIndex, nullptr, 0, blockHmac))
	{
		outFile.clear();
		outError = L"Failed to compute final HMAC block tag.";
		return false;
	}
	AppendBytes(outFile, blockHmac, sizeof(blockHmac));
	AppendU32LE(outFile, 0);

	outEntryCount = count;
	return true;
}

bool ExportVaultCategoryToKdbx(const Vault& vault,
							   uint8_t entryType,
							   const std::wstring& password,
							   const std::wstring& destPath,
							   size_t& outEntryCount,
							   std::wstring& outError)
{
	outEntryCount = 0;
	outError.clear();

	DWORD existingAttrs = GetFileAttributesW(destPath.c_str());
	if (existingAttrs != INVALID_FILE_ATTRIBUTES &&
		(existingAttrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
	{
		outError = L"The destination path must be a regular file (not a directory or link).";
		return false;
	}

	std::vector<uint8_t> fileBytes;
	ByteVecGuard fileBytesGuard(fileBytes);
	if (!BuildKdbxV41(vault, entryType, password, fileBytes, outEntryCount, outError))
		return false;

	if (!WritePrivateFileAtomic(destPath, fileBytes.data(), fileBytes.size(), &outError))
	{
		if (outError.empty())
			outError = L"Failed to write the KDBX file.";
		return false;
	}

	return true;
}
