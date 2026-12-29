// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// Headless functional test for the MCSN Passwords core (vault + generator).
// Build: see test\run_tests.bat
#include "../vault.h"
#include "../kdbx_export.h"
#include "../password_generator.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <set>

static int g_failures = 0;
static int g_checks = 0;

static void Check(bool cond, const char* what)
{
	++g_checks;
	if (!cond)
	{
		++g_failures;
		printf("  FAIL: %s\n", what);
	}
}

static void CheckW(bool cond, const wchar_t* what)
{
	++g_checks;
	if (!cond)
	{
		++g_failures;
		printf("  FAIL: %ls\n", what);
	}
}

static std::wstring TempPath(const wchar_t* name)
{
	wchar_t dir[MAX_PATH] = {};
	GetTempPathW(MAX_PATH, dir);
	std::wstring p = dir;
	p += L"mcsn_test_";
	p += name;
	return p;
}

static void DeleteFileIfExists(const std::wstring& p)
{
	DeleteFileW(p.c_str());
}

// ---------------------------------------------------------------------------

static void TestRandomBytes()
{
	printf("[RNG]\n");
	uint8_t a[64] = {};
	uint8_t b[64] = {};
	Check(GenerateRandomBytes(a, sizeof(a)), "GenerateRandomBytes(64) succeeds");
	Check(GenerateRandomBytes(b, sizeof(b)), "GenerateRandomBytes(64) succeeds (2nd)");
	Check(memcmp(a, b, sizeof(a)) != 0, "two RNG draws differ");

	bool allZero = true;
	for (uint8_t v : a) if (v != 0) { allZero = false; break; }
	Check(!allZero, "RNG output is not all zeros");

	Check(!GenerateRandomBytes(nullptr, 16), "GenerateRandomBytes(nullptr) fails");
	Check(!GenerateRandomBytes(a, 0), "GenerateRandomBytes(len=0) fails");
}

static void TestPasswordGenerator()
{
	printf("[PasswordGenerator]\n");

	// Every generated password must respect the requested length and charset.
	for (int iter = 0; iter < 200; ++iter)
	{
		std::wstring pw = PasswordGenerator::Generate(24, true, true, true, true);
		if (pw.size() != 24)
		{
			CheckW(false, L"Generate(24) returns 24 characters");
			break;
		}
	}
	CheckW(true, L"Generate(24) returns 24 characters");

	std::wstring pw = PasswordGenerator::Generate(32, true, true, true, true);
	CheckW(pw.size() == 32, L"Generate(32) length");
	CheckW(pw.find_first_not_of(PasswordGenerator::Uppercase + PasswordGenerator::Lowercase +
								PasswordGenerator::Digits + PasswordGenerator::Symbols) == std::wstring::npos,
		   L"Generate only uses the allowed character sets");

	// Minimum length is enforced.
	std::wstring shortPw = PasswordGenerator::Generate(1, true, true, true, true);
	CheckW(shortPw.size() >= (size_t)PasswordGenerator::MinLength, L"Generate clamps to MinLength");

	// Digits-only must contain only digits.
	std::wstring digits = PasswordGenerator::Generate(20, false, false, true, false);
	CheckW(digits.size() == 20, L"digits-only length");
	CheckW(digits.find_first_not_of(PasswordGenerator::Digits) == std::wstring::npos,
		   L"digits-only uses only digits");

	// No character set selected falls back to lowercase rather than returning garbage.
	std::wstring none = PasswordGenerator::Generate(20, false, false, false, false);
	CheckW(none.size() == 20, L"no charset selected still returns 20 chars");
	CheckW(none.find_first_not_of(PasswordGenerator::Lowercase) == std::wstring::npos,
		   L"no charset selected falls back to lowercase");

	// Passphrase: 6 words, all from the word list, no out-of-bounds garbage.
	for (int iter = 0; iter < 200; ++iter)
	{
		std::wstring phrase = PasswordGenerator::GeneratePassphrase(6);
		if (phrase.empty())
		{
			CheckW(false, L"GeneratePassphrase(6) is non-empty");
			break;
		}
		int words = 1;
		for (wchar_t c : phrase) if (c == L'-') ++words;
		if (words != 6)
		{
			CheckW(false, L"GeneratePassphrase(6) yields 6 words");
			break;
		}
	}
	CheckW(true, L"GeneratePassphrase(6) yields 6 words");

	// Uniqueness: 200 draws of 24 chars should all differ.
	std::set<std::wstring> seen;
	for (int i = 0; i < 200; ++i)
		seen.insert(PasswordGenerator::Generate(24, true, true, true, true));
	CheckW(seen.size() == 200, L"200 generated passwords are all distinct");

	// Strength estimation is bounded.
	int s = PasswordGenerator::EstimateStrength(pw);
	Check(s >= 0 && s <= 100, "EstimateStrength within 0..100");
	Check(PasswordGenerator::EstimateStrength(L"") == 0, "EstimateStrength(\"\") == 0");

	// MaxLength clamping.
	std::wstring hugePw = PasswordGenerator::Generate(9999, true, true, true, true);
	CheckW(hugePw.size() == (size_t)PasswordGenerator::MaxLength, L"Generate clamps to MaxLength");

	// Character-class guarantee across 50 draws.
	bool allHaveClasses = true;
	for (int iter = 0; iter < 50; ++iter)
	{
		std::wstring g = PasswordGenerator::Generate(20, true, true, true, true);
		bool hasU = g.find_first_of(PasswordGenerator::Uppercase) != std::wstring::npos;
		bool hasL = g.find_first_of(PasswordGenerator::Lowercase) != std::wstring::npos;
		bool hasD = g.find_first_of(PasswordGenerator::Digits) != std::wstring::npos;
		bool hasS = g.find_first_of(PasswordGenerator::Symbols) != std::wstring::npos;
		if (!(hasU && hasL && hasD && hasS)) { allHaveClasses = false; break; }
	}
	Check(allHaveClasses, "Generate(20, all classes) always includes all 4 classes");

	// EstimateStrength penalizes repeats, sequences, and common patterns.
	int sRepeat = PasswordGenerator::EstimateStrength(L"aaaaaaaaaaaaaaaaaaaa");
	int sCommonSeq = PasswordGenerator::EstimateStrength(L"Password1234567890!!");
	int sStrong = PasswordGenerator::EstimateStrength(pw);
	Check(sRepeat < 50, "EstimateStrength penalizes repeated-character password");
	Check(sCommonSeq < sStrong, "EstimateStrength penalizes common/sequential password below random");

	// Passphrase word list is dramatically larger than the legacy 128 words.
	std::set<std::wstring> distinctWords;
	for (int iter = 0; iter < 200; ++iter)
	{
		std::wstring phrase = PasswordGenerator::GeneratePassphrase(6);
		size_t start = 0;
		while (start <= phrase.size())
		{
			size_t dash = phrase.find(L'-', start);
			if (dash == std::wstring::npos) { distinctWords.insert(phrase.substr(start)); break; }
			distinctWords.insert(phrase.substr(start, dash - start));
			start = dash + 1;
		}
	}
	Check(distinctWords.size() > 256, "GeneratePassphrase uses expanded word list (>256 distinct words observed)");
}

static void TestVaultRoundTrip()
{
	printf("[Vault round-trip]\n");

	std::wstring path = TempPath(L"roundtrip.mcsnv");
	DeleteFileIfExists(path);

	const std::wstring password = L"correct horse battery staple";

	Vault created;
	Check(CreateVault(path, L"Test Vault", password, &created), "CreateVault succeeds");
	Check(created.unlocked, "CreateVault returns an unlocked vault");
	Check(created.name == L"Test Vault", "vault name preserved");
	Check(created.tCost == 3, "default Argon2id tCost is 3");
	Check(created.mCost == 65536, "default Argon2id mCost is 65536 KiB (64 MiB)");
	Check(created.lanes == 4, "default Argon2id lanes is 4");
	Check(created.threads == 4, "default Argon2id threads is 4");

	// Populate a few entries, including an attachment.
	VaultEntry e1;
	e1.title = L"GitHub";
	e1.type = 0;
	e1.username = L"octocat";
	e1.password = L"s3cr3t!";
	e1.url = L"https://github.com";
	e1.note = L"work account";
	e1.category = L"Work";
	e1.favorite = true;
	e1.tags = { L"dev", L"git" };
	created.entries.push_back(e1);

	VaultEntry e2;
	e2.title = L"Long note";
	e2.type = 1;
	std::wstring longNote(5000, L'x');
	e2.note = longNote;
	created.entries.push_back(e2);

	VaultEntry e3;
	e3.title = L"Attachment";
	e3.type = 2;
	e3.fileName = L"secret.bin";
	std::vector<uint8_t> plain = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	Check(GenerateRandomBytes(e3.fileId, 16), "attachment fileId generated");
	std::wstring srcPath = TempPath(L"roundtrip_src.bin");
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(plain.data(), 1, plain.size(), f); fclose(f); }
	}
	Check(EncryptAttachmentFile(created.key, srcPath, e3.fileId, 16, e3),
		  "EncryptAttachmentFile succeeds");
	DeleteFileIfExists(srcPath);
	created.entries.push_back(e3);

	created.folders = { L"Work", L"Personal" };
	created.tags = { L"dev", L"git" };

	Check(SaveVault(path, created), "SaveVault succeeds");
	uint8_t firstNonce[12];
	memcpy(firstNonce, created.nonce, sizeof(firstNonce));

	// Re-save over the existing file (regression: MoveFileW without REPLACE_EXISTING).
	Check(SaveVault(path, created), "SaveVault overwrites an existing vault");
	Check(memcmp(firstNonce, created.nonce, sizeof(firstNonce)) != 0,
		  "SaveVault generates a fresh GCM nonce on every save");

	Vault loaded;
	Check(OpenVault(path, password, loaded), "OpenVault succeeds");
	Check(loaded.unlocked, "loaded vault is unlocked");
	Check(loaded.name == L"Test Vault", "loaded name matches");
	Check(loaded.tCost == 3, "loaded Argon2id tCost matches header");
	Check(loaded.mCost == 65536, "loaded Argon2id mCost matches header");
	Check(loaded.lanes == 4, "loaded Argon2id lanes matches header");
	Check(loaded.threads == 4, "loaded Argon2id threads matches header");
	Check(loaded.entries.size() == 3, "loaded entry count matches");
	Check(loaded.folders.size() == 2, "loaded folder count matches");

	if (loaded.entries.size() == 3)
	{
		Check(loaded.entries[0].title == L"GitHub", "entry 0 title");
		Check(loaded.entries[0].username == L"octocat", "entry 0 username");
		Check(loaded.entries[0].password == L"s3cr3t!", "entry 0 password");
		Check(loaded.entries[0].url == L"https://github.com", "entry 0 url");
		Check(loaded.entries[0].category == L"Work", "entry 0 category");
		Check(loaded.entries[0].favorite, "entry 0 favorite");
		Check(loaded.entries[0].tags.size() == 2, "entry 0 tag count");

		Check(loaded.entries[1].note == longNote, "long note survives round-trip (no 511-char truncation)");

		Check(loaded.entries[2].hasAttachment, "entry 2 has attachment");
		Check(memcmp(loaded.entries[2].fileId, e3.fileId, 16) == 0, "fileId survives round-trip");

		std::vector<uint8_t> decrypted;
		Check(DecryptAttachment(loaded, 2, decrypted), "DecryptAttachment succeeds");
		Check(decrypted == plain, "attachment plaintext matches");
	}

	// Wrong password must fail.
	Vault bad;
	Check(!OpenVault(path, L"wrong password", bad), "OpenVault rejects a wrong password");

	// Tampered file must fail.
	{
		FILE* f = nullptr;
		_wfopen_s(&f, path.c_str(), L"r+b");
		if (f)
		{
			fseek(f, 100, SEEK_SET);
			int c = fgetc(f);
			fseek(f, 100, SEEK_SET);
			fputc(c ^ 0xFF, f);
			fclose(f);
		}
		Vault tampered;
		Check(!OpenVault(path, password, tampered), "OpenVault rejects a tampered file");
	}

	DeleteFileIfExists(path);
}

static void TestAttachmentIndexIndependence()
{
	printf("[Attachment AAD independence]\n");

	std::wstring path = TempPath(L"aad.mcsnv");
	DeleteFileIfExists(path);
	const std::wstring password = L"pw-for-aad-test";

	Vault v;
	Check(CreateVault(path, L"AAD", password, &v), "CreateVault for AAD test");

	std::vector<uint8_t> plain = { 42, 43, 44, 45 };
	std::wstring srcPath = TempPath(L"aad_src.bin");
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(plain.data(), 1, plain.size(), f); fclose(f); }
	}
	for (int i = 0; i < 3; ++i)
	{
		VaultEntry e;
		e.title = L"entry" + std::to_wstring(i);
		e.type = 2;
		e.fileName = L"f" + std::to_wstring(i);
		Check(GenerateRandomBytes(e.fileId, 16), "fileId generated");
		Check(EncryptAttachmentFile(v.key, srcPath, e.fileId, 16, e),
			  "attachment encrypted");
		v.entries.push_back(e);
	}
	DeleteFileIfExists(srcPath);
	Check(SaveVault(path, v), "SaveVault for AAD test");

	Vault loaded;
	Check(OpenVault(path, password, loaded), "OpenVault for AAD test");
	if (loaded.entries.size() != 3)
	{
		DeleteFileIfExists(path);
		return;
	}

	// Delete the first entry: the remaining attachments must still decrypt.
	loaded.entries.erase(loaded.entries.begin());
	Check(SaveVault(path, loaded), "SaveVault after deleting entry 0");

	Vault reloaded;
	Check(OpenVault(path, password, reloaded), "OpenVault after deletion");
	Check(reloaded.entries.size() == 2, "two entries remain");
	for (size_t i = 0; i < reloaded.entries.size(); ++i)
	{
		std::vector<uint8_t> out;
		Check(DecryptAttachment(reloaded, (uint32_t)i, out),
			  "attachment still decrypts after an earlier entry was deleted");
		Check(out == plain, "attachment plaintext still matches");
	}

	DeleteFileIfExists(path);
}

static void TestChunkedAttachmentRoundTrip()
{
	printf("[Chunked attachment round-trip]\n");

	std::wstring path = TempPath(L"chunked.mcsnv");
	std::wstring srcPath = TempPath(L"chunked_src.bin");
	std::wstring outPath = TempPath(L"chunked_out.bin");
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);

	const std::wstring password = L"chunked-attachment-password";

	// Larger than one 4 MiB chunk so the multi-chunk path is exercised.
	const size_t plainSize = 9u * 1024u * 1024u + 12345u;
	std::vector<uint8_t> plain(plainSize);
	for (size_t i = 0; i < plainSize; ++i)
		plain[i] = (uint8_t)((i * 31u + 7u) & 0xFF);

	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(plain.data(), 1, plain.size(), f); fclose(f); }
	}

	Vault v;
	Check(CreateVault(path, L"Chunked", password, &v), "CreateVault for chunked test");

	VaultEntry e;
	e.title = L"Big file";
	e.type = 2;
	e.fileName = L"big.bin";
	Check(GenerateRandomBytes(e.fileId, 16), "chunked fileId generated");
	Check(EncryptAttachmentFile(v.key, srcPath, e.fileId, 16, e),
		  "EncryptAttachmentFile succeeds for a multi-chunk file");
	Check(e.fileStorage != nullptr, "chunked entry uses on-disk storage");
	Check(e.fileStorage && e.fileStorage->chunkCount == 3, "9 MiB file splits into 3 chunks");
	Check(e.fileStorage && e.fileStorage->plainSize == plainSize, "plainSize recorded");
	Check(e.fileSize == plainSize, "entry fileSize recorded");
	v.entries.push_back(e);

	Check(SaveVault(path, v), "SaveVault with chunked attachment");

	Vault loaded;
	Check(OpenVault(path, password, loaded), "OpenVault with chunked attachment");
	if (loaded.entries.size() == 1)
	{
		Check(loaded.entries[0].fileStorage != nullptr, "loaded entry uses chunked storage");
		Check(loaded.entries[0].fileSize == plainSize, "loaded fileSize matches");

		uint64_t reported = 0;
		Check(GetAttachmentPlaintextSize(loaded, 0, reported), "GetAttachmentPlaintextSize succeeds");
		Check(reported == plainSize, "GetAttachmentPlaintextSize matches");

		Check(DecryptAttachmentToFile(loaded, 0, outPath), "DecryptAttachmentToFile succeeds");
		std::vector<uint8_t> out;
		{
			FILE* f = nullptr;
			_wfopen_s(&f, outPath.c_str(), L"rb");
			if (f)
			{
				fseek(f, 0, SEEK_END);
				long sz = ftell(f);
				fseek(f, 0, SEEK_SET);
				if (sz > 0)
				{
					out.resize((size_t)sz);
					fread(out.data(), 1, out.size(), f);
				}
				fclose(f);
			}
		}
		Check(out == plain, "streamed decryption reproduces the original bytes");

		std::vector<uint8_t> inMem;
		Check(DecryptAttachment(loaded, 0, inMem), "DecryptAttachment succeeds for chunked entry");
		Check(inMem == plain, "in-memory decryption matches");
	}

	// Tampering with a chunk must be detected.
	{
		FILE* f = nullptr;
		_wfopen_s(&f, path.c_str(), L"r+b");
		if (f)
		{
			fseek(f, 0, SEEK_END);
			long sz = ftell(f);
			fseek(f, sz - 100, SEEK_SET);
			int c = fgetc(f);
			fseek(f, sz - 100, SEEK_SET);
			fputc(c ^ 0xFF, f);
			fclose(f);
		}
		Vault tampered;
		if (OpenVault(path, password, tampered) && tampered.entries.size() == 1)
		{
			std::vector<uint8_t> out;
			Check(!DecryptAttachment(tampered, 0, out),
				  "tampered chunk fails authentication");
		}
		else
		{
			Check(true, "tampered chunk rejected at open");
		}
	}

	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);
}

struct ProgressRecorder
{
	std::vector<uint64_t> done;
	std::vector<uint64_t> total;
};

static void RecordProgress(void* ctx, uint64_t done, uint64_t total)
{
	auto* r = (ProgressRecorder*)ctx;
	r->done.push_back(done);
	r->total.push_back(total);
}

static bool ProgressIsMonotonic(const ProgressRecorder& r, uint64_t expectedTotal)
{
	if (r.done.empty())
		return false;
	for (size_t i = 1; i < r.done.size(); ++i)
	{
		if (r.done[i] < r.done[i - 1])
			return false;
	}
	for (size_t i = 0; i < r.total.size(); ++i)
	{
		if (r.total[i] != expectedTotal)
			return false;
	}
	return r.done.back() == expectedTotal;
}

static void TestProgressCallbacks()
{
	printf("[Progress callbacks]\n");

	std::wstring path = TempPath(L"progress.mcsnv");
	std::wstring srcPath = TempPath(L"progress_src.bin");
	std::wstring outPath = TempPath(L"progress_out.bin");
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);

	const std::wstring password = L"progress-password";
	const size_t plainSize = 9u * 1024u * 1024u + 4321u;
	std::vector<uint8_t> plain(plainSize, 0x5A);
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(plain.data(), 1, plain.size(), f); fclose(f); }
	}

	Vault v;
	Check(CreateVault(path, L"Progress", password, &v), "CreateVault for progress test");

	VaultEntry e;
	e.title = L"Progress file";
	e.type = 2;
	e.fileName = L"progress.bin";
	Check(GenerateRandomBytes(e.fileId, 16), "progress fileId generated");

	ProgressRecorder encRec;
	Check(EncryptAttachmentFile(v.key, srcPath, e.fileId, 16, e, RecordProgress, &encRec),
		  "EncryptAttachmentFile with progress callback");
	Check(ProgressIsMonotonic(encRec, plainSize),
		  "encrypt progress is monotonic and reaches the total");
	v.entries.push_back(e);

	ProgressRecorder saveRec;
	Check(SaveVault(path, v, RecordProgress, &saveRec), "SaveVault with progress callback");
	Check(!saveRec.done.empty(), "save progress reported");
	Check(saveRec.total.size() == saveRec.done.size() && saveRec.total[0] > 0,
		  "save progress has a positive total");
	bool saveMonotonic = true;
	for (size_t i = 1; i < saveRec.done.size(); ++i)
	{
		if (saveRec.done[i] < saveRec.done[i - 1])
			saveMonotonic = false;
	}
	Check(saveMonotonic, "save progress is monotonic");
	Check(saveRec.done.back() == saveRec.total.back(), "save progress reaches the total");

	Vault loaded;
	ProgressRecorder openRec;
	Check(OpenVault(path, password, loaded, RecordProgress, &openRec),
		  "OpenVault with progress callback");
	Check(!openRec.done.empty(), "open progress reported");
	Check(openRec.total.size() == openRec.done.size() && openRec.total[0] > 0,
		  "open progress has a positive total");
	bool openMonotonic = true;
	for (size_t i = 1; i < openRec.done.size(); ++i)
	{
		if (openRec.done[i] < openRec.done[i - 1])
			openMonotonic = false;
	}
	Check(openMonotonic, "open progress is monotonic");
	Check(openRec.done.back() == openRec.total.back(), "open progress reaches the total");
	if (loaded.entries.size() == 1)
	{
		ProgressRecorder decRec;
		Check(DecryptAttachmentToFile(loaded, 0, outPath, RecordProgress, &decRec),
			  "DecryptAttachmentToFile with progress callback");
		Check(ProgressIsMonotonic(decRec, plainSize),
			  "decrypt progress is monotonic and reaches the total");
	}

	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);
}

static void PatchHeaderU32(const std::wstring& path, long offset, uint32_t value)
{
	FILE* f = nullptr;
	_wfopen_s(&f, path.c_str(), L"r+b");
	if (!f) return;
	uint8_t bytes[4] = {
		(uint8_t)(value & 0xFF),
		(uint8_t)((value >> 8) & 0xFF),
		(uint8_t)((value >> 16) & 0xFF),
		(uint8_t)((value >> 24) & 0xFF)
	};
	fseek(f, offset, SEEK_SET);
	fwrite(bytes, 1, 4, f);
	fclose(f);
}

static void TestRejectsOutOfRangeKdfParams()
{
	printf("[KDF parameter validation]\n");

	std::wstring path = TempPath(L"kdf.mcsnv");
	DeleteFileIfExists(path);
	const std::wstring password = L"kdf-validation-password";

	Vault v;
	Check(CreateVault(path, L"KDF", password, &v), "CreateVault for KDF test");

	Vault bad;
	// Patch mCost in the header (offset 32) to 0xFFFFFFFF (4 TiB) and confirm OpenVault rejects it.
	PatchHeaderU32(path, 32, 0xFFFFFFFFu);
	Check(!OpenVault(path, password, bad), "OpenVault rejects an out-of-range mCost");

	// Downgrade mCost below the 64 MiB (65536 KiB) floor.
	PatchHeaderU32(path, 32, 8u);
	Check(!OpenVault(path, password, bad), "OpenVault rejects downgraded mCost=8 KiB");

	PatchHeaderU32(path, 32, 65535u);
	Check(!OpenVault(path, password, bad), "OpenVault rejects mCost=65535 (< 65536)");

	// Restore valid mCost and downgrade tCost (offset 28) below the 3-pass floor.
	PatchHeaderU32(path, 32, 65536u);
	PatchHeaderU32(path, 28, 1u);
	Check(!OpenVault(path, password, bad), "OpenVault rejects downgraded tCost=1");

	PatchHeaderU32(path, 28, 2u);
	Check(!OpenVault(path, password, bad), "OpenVault rejects tCost=2 (< 3)");

	// Restore valid tCost and confirm the vault still opens.
	PatchHeaderU32(path, 28, 3u);
	Vault ok;
	Check(OpenVault(path, password, ok), "OpenVault accepts vault at KDF floor (m=65536, t=3)");
	LockVault(ok);

	// Enforce 12-character master password minimum in CreateVault.
	std::wstring shortPath = TempPath(L"shortpw.mcsnv");
	DeleteFileIfExists(shortPath);
	Check(!CreateVault(shortPath, L"Short", L"12345678901"), "CreateVault rejects 11-char password");
	Check(GetFileAttributesW(shortPath.c_str()) == INVALID_FILE_ATTRIBUTES, "rejected short password writes no file");
	// 12 code units of 'a' + combining acute normalize to 6 'á' characters under NFKC.
	Check(!CreateVault(shortPath, L"ShortNfkc", L"a\u0301a\u0301a\u0301a\u0301a\u0301a\u0301"),
		  "CreateVault rejects password that NFKC-normalizes below 12 chars");
	Check(!CreateVault(shortPath, L"WeakRepeat", L"aaaaaaaaaaaa"), "CreateVault rejects repeated-char password");
	Check(!CreateVault(shortPath, L"WeakSeq", L"123456789012"), "CreateVault rejects pure sequential password");
	Check(!CreateVault(shortPath, L"WeakCommon", L"password1234"), "CreateVault rejects common weak password");
	Check(IsWeakMasterPassword(L"qwerty123456"), "IsWeakMasterPassword flags qwerty123456");
	Check(!IsWeakMasterPassword(L"K9#mP2!qR7@x"), "IsWeakMasterPassword accepts strong 12-char password");
	Check(CreateVault(shortPath, L"MinOk", L"K9#mP2!qR7@x"), "CreateVault accepts strong 12-char password");
	DeleteFileIfExists(shortPath);

	// Tunable Argon2id parameters above the floor (128 MiB, 4 passes, 4 lanes).
	std::wstring highPath = TempPath(L"highkdf.mcsnv");
	DeleteFileIfExists(highPath);
	Vault highV;
	Check(CreateVault(highPath, L"HighKdf", L"K9#mP2!qR7@x", &highV, 4, 131072, 4),
		  "CreateVault accepts higher Argon2id profile (128 MiB, 4 passes)");
	Check(highV.tCost == 4 && highV.mCost == 131072 && highV.lanes == 4,
		  "CreateVault stores custom Argon2id parameters");
	LockVault(highV);
	Vault highOpen;
	Check(OpenVault(highPath, L"K9#mP2!qR7@x", highOpen), "OpenVault opens custom Argon2id profile vault");
	Check(highOpen.tCost == 4 && highOpen.mCost == 131072 && highOpen.lanes == 4,
		  "reopened vault preserves custom Argon2id parameters");
	LockVault(highOpen);
	DeleteFileIfExists(highPath);

	DeleteFileIfExists(shortPath);
	DeleteFileIfExists(path);
}

static void TestPasswordUnicodeNormalization()
{
	printf("[Password NFKC normalization]\n");

	std::wstring path = TempPath(L"nfkc.mcsnv");
	DeleteFileIfExists(path);

	// Composed U+00E9 vs decomposed 'e' + U+0301 must unlock the same vault.
	const std::wstring composed = L"caf\u00e9-password";
	const std::wstring decomposed = L"cafe\u0301-password";

	Vault v;
	Check(CreateVault(path, L"NFKC", composed, &v), "CreateVault with composed password");

	Vault loaded;
	Check(OpenVault(path, decomposed, loaded), "OpenVault accepts canonically equivalent password");

	DeleteFileIfExists(path);
}

static void TestLockWipesSecrets()
{
	printf("[LockVault]\n");

	std::wstring path = TempPath(L"lock.mcsnv");
	DeleteFileIfExists(path);

	Vault v;
	Check(CreateVault(path, L"Lock", L"lock-password", &v), "CreateVault for lock test");

	VaultEntry e;
	e.title = L"t";
	e.password = L"super-secret";
	Check(GenerateRandomBytes(e.fileId, 16), "fileId generated");
	v.entries.push_back(e);

	LockVault(v);
	Check(!v.unlocked, "LockVault clears the unlocked flag");
	Check(v.entries.empty(), "LockVault clears entries");
	bool keyZero = true;
	for (uint8_t b : v.key) if (b != 0) { keyZero = false; break; }
	Check(keyZero, "LockVault zeroes the key");

	DeleteFileIfExists(path);
}

static void TestCreditCardRoundTrip()
{
	printf("[Credit card round-trip]\n");

	std::wstring path = TempPath(L"cards.mcsnv");
	DeleteFileIfExists(path);

	const std::wstring password = L"card-vault-password";
	Vault created;
	Check(CreateVault(path, L"Card Vault", password, &created), "CreateVault for card test");

	VaultEntry card;
	card.title = L"Travel Card";
	card.type = 3;
	card.cardNumber = L"4111 1111 1111 1111";
	card.cardholderName = L"Jane Doe";
	card.cardExpiration = L"12/29";
	card.cardCvv = L"123";
	card.category = L"Finance";
	created.entries.push_back(card);
	created.cardCategories = { L"Finance", L"Travel" };

	Check(SaveVault(path, created), "SaveVault writes credit card fields");

	Vault loaded;
	Check(OpenVault(path, password, loaded), "OpenVault reads credit card fields");
	Check(loaded.entries.size() == 1, "loaded card entry count matches");
	Check(loaded.cardCategories.size() == 2, "loaded cardCategories count matches");
	if (loaded.entries.size() == 1)
	{
		const VaultEntry& c = loaded.entries[0];
		Check(c.type == 3, "card entry type is 3");
		Check(c.title == L"Travel Card", "card title survives round-trip");
		Check(c.cardNumber == L"4111 1111 1111 1111", "card number survives round-trip");
		Check(c.cardholderName == L"Jane Doe", "cardholder name survives round-trip");
		Check(c.cardExpiration == L"12/29", "expiration survives round-trip");
		Check(c.cardCvv == L"123", "CVV survives round-trip");
		Check(c.category == L"Finance", "card category survives round-trip");
	}
	if (loaded.cardCategories.size() == 2)
	{
		Check(loaded.cardCategories[0] == L"Finance", "cardCategories[0] survives round-trip");
		Check(loaded.cardCategories[1] == L"Travel", "cardCategories[1] survives round-trip");
	}

	LockVault(loaded);
	Check(loaded.cardCategories.empty(), "LockVault clears cardCategories");

	DeleteFileIfExists(path);
}

static void TestUtf8RoundTrip()
{
	printf("[UTF-8 conversion]\n");
	const std::wstring original = L"h\u00e9llo \u4e16\u754c \U0001F512";
	std::string utf8 = WideToUtf8(original);
	Check(!utf8.empty(), "WideToUtf8 produces output");
	Check(Utf8ToWide(utf8) == original, "UTF-8 round-trip preserves non-ASCII");
	Check(Utf8ToWide("") == L"", "Utf8ToWide(\"\") is empty");
	Check(WideToUtf8(L"") == "", "WideToUtf8(\"\") is empty");
}

static bool HasNoTempFiles(const std::wstring& vaultPath)
{
	std::wstring pattern = vaultPath + L"*.tmp";
	WIN32_FIND_DATAW fd = {};
	HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
	if (hFind == INVALID_HANDLE_VALUE)
		return true;
	FindClose(hFind);
	return false;
}

static bool HasProtectedCurrentUserOnlyDacl(const std::wstring& filePath)
{
	HANDLE hToken = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
		return false;
	DWORD needed = 0;
	GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
	std::vector<uint8_t> tokBuf(needed);
	bool gotUser = needed > 0 && GetTokenInformation(hToken, TokenUser, tokBuf.data(), needed, &needed);
	CloseHandle(hToken);
	if (!gotUser) return false;
	PSID currentSid = ((TOKEN_USER*)tokBuf.data())->User.Sid;

	PACL pDacl = nullptr;
	PSECURITY_DESCRIPTOR pSd = nullptr;
	if (GetNamedSecurityInfoW(filePath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
							  nullptr, nullptr, &pDacl, nullptr, &pSd) != ERROR_SUCCESS)
		return false;

	bool ok = false;
	SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
	DWORD rev = 0;
	if (GetSecurityDescriptorControl(pSd, &ctrl, &rev) &&
		(ctrl & SE_DACL_PROTECTED) && pDacl != nullptr)
	{
		ACL_SIZE_INFORMATION info = {};
		if (GetAclInformation(pDacl, &info, sizeof(info), AclSizeInformation) && info.AceCount == 1)
		{
			LPVOID pAce = nullptr;
			if (GetAce(pDacl, 0, &pAce))
			{
				auto* hdr = (ACE_HEADER*)pAce;
				if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE)
				{
					auto* allowed = (ACCESS_ALLOWED_ACE*)pAce;
					PSID aceSid = (PSID)&allowed->SidStart;
					ok = EqualSid(aceSid, currentSid) &&
						 (allowed->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
				}
			}
		}
	}

	LocalFree(pSd);
	return ok;
}

static void TestVaultFileSecurity()
{
	printf("[Vault temp file hardening]\n");

	std::wstring path = TempPath(L"secure_write.mcsnv");
	std::wstring predictableTmp = path + L".tmp";
	DeleteFileIfExists(path);
	DeleteFileIfExists(predictableTmp);

	// Plant a sentinel at path + ".tmp" to prove WriteVaultFile uses a random
	// CREATE_NEW temp name and never clobbers a predictable .tmp path.
	{
		FILE* f = nullptr;
		_wfopen_s(&f, predictableTmp.c_str(), L"wb");
		if (f) { fwrite("SENTINEL", 1, 8, f); fclose(f); }
	}

	const std::wstring password = L"secure-temp-test-pw";
	Vault v;
	Check(CreateVault(path, L"Secure", password, &v), "CreateVault succeeds with hardened temp write");
	Check(HasProtectedCurrentUserOnlyDacl(path), "created vault has protected current-user-only DACL");

	// Confirm the predictable .tmp sentinel was untouched.
	{
		char buf[16] = {};
		size_t n = 0;
		FILE* f = nullptr;
		_wfopen_s(&f, predictableTmp.c_str(), L"rb");
		if (f) { n = fread(buf, 1, sizeof(buf), f); fclose(f); }
		Check(n == 8 && memcmp(buf, "SENTINEL", 8) == 0, "predictable .tmp file is untouched");
	}
	DeleteFileIfExists(predictableTmp);
	Check(HasNoTempFiles(path), "no leftover .tmp files after CreateVault");

	// SaveVault replaces the existing vault via ReplaceFileW.
	VaultEntry e;
	e.title = L"Saved Entry";
	e.type = 0;
	e.username = L"alice";
	e.password = L"secret-entry-pw";
	v.entries.push_back(e);
	Check(SaveVault(path, v), "SaveVault succeeds via atomic replace");
	Check(HasNoTempFiles(path), "no leftover .tmp files after SaveVault");
	Check(HasProtectedCurrentUserOnlyDacl(path), "replaced vault retains protected current-user-only DACL");

	// Force a failure mid-WriteVaultFile (missing chunked attachment backing file)
	// and confirm the temp file is deleted and the existing vault stays intact.
	VaultEntry badAtt;
	badAtt.title = L"Missing Backing File";
	badAtt.type = 2;
	badAtt.hasAttachment = true;
	badAtt.fileStorage = std::make_shared<AttachmentStorage>();
	badAtt.fileStorage->tempPath = TempPath(L"does_not_exist_chunk.bin");
	badAtt.fileStorage->chunkCount = 1;
	badAtt.fileStorage->chunkSize = 1024;
	badAtt.fileStorage->plainSize = 16;
	v.entries.push_back(badAtt);

	Check(!SaveVault(path, v), "SaveVault fails cleanly when attachment backing file is missing");
	Check(HasNoTempFiles(path), "failed SaveVault leaves no .tmp files behind");

	Vault reopened;
	Check(OpenVault(path, password, reopened), "original vault remains readable after failed SaveVault");
	Check(reopened.entries.size() == 1 && reopened.entries[0].title == L"Saved Entry",
		  "original vault contents preserved after failed SaveVault");

	LockVault(reopened);
	LockVault(v);
	DeleteFileIfExists(path);
}

static bool TestGcmEncrypt(const uint8_t key[32], const uint8_t nonce[12],
						   const uint8_t* aad, size_t aadLen,
						   const uint8_t* pt, size_t ptLen,
						   std::vector<uint8_t>& ct, uint8_t tag[16])
{
	BCRYPT_ALG_HANDLE hAlg = nullptr;
	BCRYPT_KEY_HANDLE hKey = nullptr;
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0)))
		return false;
	bool ok = false;
	if (BCRYPT_SUCCESS(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
		(PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) &&
		BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key, 32, 0)))
	{
		BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
		BCRYPT_INIT_AUTH_MODE_INFO(info);
		info.pbNonce = (PUCHAR)nonce;
		info.cbNonce = 12;
		info.pbAuthData = (PUCHAR)aad;
		info.cbAuthData = (ULONG)aadLen;
		info.pbTag = tag;
		info.cbTag = 16;
		ct.resize(ptLen);
		ULONG outLen = 0;
		ok = BCRYPT_SUCCESS(BCryptEncrypt(hKey, (PUCHAR)pt, (ULONG)ptLen, &info,
			nullptr, 0, ct.empty() ? nullptr : ct.data(), (ULONG)ptLen, &outLen, 0)) && outLen == ptLen;
		BCryptDestroyKey(hKey);
	}
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return ok;
}

static void AppendU32(std::vector<uint8_t>& b, uint32_t v)
{
	b.push_back((uint8_t)(v & 0xFF));
	b.push_back((uint8_t)((v >> 8) & 0xFF));
	b.push_back((uint8_t)((v >> 16) & 0xFF));
	b.push_back((uint8_t)((v >> 24) & 0xFF));
}

static void AppendU64(std::vector<uint8_t>& b, uint64_t v)
{
	for (int i = 0; i < 8; i++) b.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
}

static void AppendStr(std::vector<uint8_t>& b, const char* s)
{
	uint32_t len = (uint32_t)strlen(s);
	AppendU32(b, len);
	b.insert(b.end(), s, s + len);
}

static void AppendV6Entry(std::vector<uint8_t>& b, bool hasAttachment, uint32_t tagCount = 0)
{
	b.push_back(0); // type
	AppendStr(b, "Entry");
	AppendStr(b, "user");
	AppendStr(b, "pass");
	AppendStr(b, "url");
	AppendStr(b, "note");
	AppendStr(b, "cat");
	AppendStr(b, hasAttachment ? "file.bin" : "");
	b.push_back(hasAttachment ? 1 : 0);
	for (int i = 0; i < 16; i++) b.push_back((uint8_t)(i + 1)); // fileId
	b.push_back(0); // favorite
	AppendU32(b, tagCount);
	for (uint32_t i = 0; i < tagCount; i++) AppendStr(b, "t");
	AppendStr(b, ""); // cardNumber
	AppendStr(b, ""); // cardholderName
	AppendStr(b, ""); // cardExpiration
	AppendStr(b, ""); // cardCvv
}

static bool WriteCraftedVault(const std::wstring& path, const Vault& keySrc,
							  uint32_t formatVersion, const std::vector<uint8_t>& payload,
							  const std::vector<uint8_t>& trailer)
{
	uint8_t header[80] = {};
	const uint8_t magic[8] = { 'M', 'C', 'S', 'N', 'V', '1', 0, 0 };
	memcpy(header, magic, 8);
	header[8] = (uint8_t)(formatVersion & 0xFF);
	header[9] = (uint8_t)((formatVersion >> 8) & 0xFF);
	header[10] = (uint8_t)((formatVersion >> 16) & 0xFF);
	header[11] = (uint8_t)((formatVersion >> 24) & 0xFF);
	memcpy(&header[12], keySrc.salt, 16);
	auto putU32 = [&](int off, uint32_t v) {
		header[off] = (uint8_t)(v & 0xFF);
		header[off + 1] = (uint8_t)((v >> 8) & 0xFF);
		header[off + 2] = (uint8_t)((v >> 16) & 0xFF);
		header[off + 3] = (uint8_t)((v >> 24) & 0xFF);
	};
	putU32(28, keySrc.tCost);
	putU32(32, keySrc.mCost);
	putU32(36, keySrc.lanes);
	putU32(40, keySrc.threads);
	uint8_t nonce[12] = {};
	if (!GenerateRandomBytes(nonce, 12)) return false;
	memcpy(&header[44], nonce, 12);
	uint64_t pSize = payload.size();
	for (int i = 0; i < 8; i++) header[72 + i] = (uint8_t)((pSize >> (i * 8)) & 0xFF);

	uint8_t tag[16] = {};
	std::vector<uint8_t> ct;
	if (!TestGcmEncrypt(keySrc.key, nonce, header, sizeof(header),
						payload.data(), payload.size(), ct, tag))
		return false;
	memcpy(&header[56], tag, 16);

	HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (h == INVALID_HANDLE_VALUE) return false;
	DWORD written = 0;
	bool ok = WriteFile(h, header, sizeof(header), &written, nullptr) && written == sizeof(header);
	if (ok && !ct.empty())
		ok = WriteFile(h, ct.data(), (DWORD)ct.size(), &written, nullptr) && written == ct.size();
	if (ok && !trailer.empty())
		ok = WriteFile(h, trailer.data(), (DWORD)trailer.size(), &written, nullptr) && written == trailer.size();
	CloseHandle(h);
	return ok;
}

static void AppendEmptySectionsAndAttDir(std::vector<uint8_t>& p, uint32_t attCount)
{
	AppendU32(p, 0); // folders
	AppendU32(p, 0); // vault tags
	AppendU32(p, 0); // pw categories
	AppendU32(p, 0); // note categories
	AppendU32(p, 0); // card categories
	AppendU32(p, attCount);
}

static void AppendAttDirNonChunked(std::vector<uint8_t>& p, uint32_t entryIndex, uint64_t plainSize)
{
	AppendU32(p, entryIndex);
	for (int i = 0; i < 12; i++) p.push_back((uint8_t)(0x10 + i)); // nonce
	for (int i = 0; i < 16; i++) p.push_back((uint8_t)(0x20 + i)); // tag
	p.push_back(0); // non-chunked
	AppendU64(p, plainSize);
}

static void AppendAttDirChunked(std::vector<uint8_t>& p, uint32_t entryIndex,
								uint64_t chunkCount, uint32_t chunkSize, uint64_t plainSize)
{
	AppendU32(p, entryIndex);
	for (int i = 0; i < 12; i++) p.push_back((uint8_t)(0x10 + i)); // nonce
	for (int i = 0; i < 16; i++) p.push_back((uint8_t)(0x20 + i)); // tag
	p.push_back(1); // chunked
	AppendU64(p, chunkCount);
	AppendU32(p, chunkSize);
	AppendU64(p, plainSize);
}

static void TestFormatVersionBoundsAndAttDir()
{
	printf("[Format version, count bounds, and attDir validation]\n");

	std::wstring basePath = TempPath(L"crafted_base.mcsnv");
	std::wstring testPath = TempPath(L"crafted_case.mcsnv");
	const std::wstring pw = L"crafted-vault-test-pw";
	DeleteFileIfExists(basePath);
	DeleteFileIfExists(testPath);

	Vault keySrc;
	Check(CreateVault(basePath, L"Base", pw, &keySrc), "CreateVault for crafted tests succeeds");
	DeleteFileIfExists(basePath);

	auto expectOpen = [&](bool want, uint32_t ver, const std::vector<uint8_t>& payload,
						  const std::vector<uint8_t>& trailer, const char* label) {
		DeleteFileIfExists(testPath);
		Check(WriteCraftedVault(testPath, keySrc, ver, payload, trailer), label);
		Vault out;
		bool got = OpenVault(testPath, pw, out);
		Check(got == want, label);
		if (!want) Check(!out.unlocked && out.entries.empty(), "rejected vault leaves Vault locked and empty");
		LockVault(out);
		DeleteFileIfExists(testPath);
	};

	// Baseline valid v7 vault with 1 non-chunked attachment and exact trailer.
	{
		std::vector<uint8_t> p;
		AppendStr(p, "Valid");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 0, 12);
		std::vector<uint8_t> tr(12, 0xAB);
		expectOpen(true, 7, p, tr, "valid crafted v7 vault with exact attDir opens");
	}

	// Finding 7 / 13: reject unsupported legacy and future format versions (0-6, 9, 0xFFFFFFFF).
	{
		std::vector<uint8_t> p;
		AppendStr(p, "BadVer");
		AppendU32(p, 0);
		AppendEmptySectionsAndAttDir(p, 0);
		std::vector<uint8_t> tr;
		expectOpen(false, 0, p, tr, "formatVersion 0 rejected");
		expectOpen(false, 1, p, tr, "formatVersion 1 (plaintext attachments) rejected");
		expectOpen(false, 2, p, tr, "formatVersion 2 (legacy) rejected");
		expectOpen(false, 3, p, tr, "formatVersion 3 (legacy) rejected");
		expectOpen(false, 4, p, tr, "formatVersion 4 (legacy) rejected");
		expectOpen(false, 5, p, tr, "formatVersion 5 (legacy) rejected");
		expectOpen(false, 6, p, tr, "formatVersion 6 (legacy) rejected");
		expectOpen(false, 10, p, tr, "formatVersion 10 rejected");
		expectOpen(false, 0xFFFFFFFFu, p, tr, "formatVersion 0xFFFFFFFF rejected");
	}

	// Finding 8: reject excessive/inconsistent counts in DeserializeVault.
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TooManyEntries");
		AppendU32(p, 100001);
		expectOpen(false, 7, p, {}, "entryCount > kMaxVaultEntries rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TruncatedEntries");
		AppendU32(p, 5);
		expectOpen(false, 7, p, {}, "entryCount exceeding remaining bytes rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TooManyTags");
		AppendU32(p, 1);
		AppendV6Entry(p, false, 257);
		expectOpen(false, 7, p, {}, "entry tagCount > kMaxTagsPerEntry rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TooManyFolders");
		AppendU32(p, 0);
		AppendU32(p, 10001);
		expectOpen(false, 7, p, {}, "folderCount > kMaxVaultFolders rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TooManyVaultTags");
		AppendU32(p, 0);
		AppendU32(p, 0);
		AppendU32(p, 10001);
		expectOpen(false, 7, p, {}, "vaultTagCount > kMaxVaultTags rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TooManyCategories");
		AppendU32(p, 0);
		AppendU32(p, 0);
		AppendU32(p, 0);
		AppendU32(p, 10001);
		expectOpen(false, 7, p, {}, "pwCatCount > kMaxVaultCategories rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "AttExceedsEntries");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 2);
		AppendAttDirNonChunked(p, 0, 4);
		AppendAttDirNonChunked(p, 0, 4);
		expectOpen(false, 7, p, std::vector<uint8_t>(8, 0), "attCount > entries.size() rejected");
	}

	// Finding 7: reject duplicate, out-of-range, mismatched, truncated, extra, and malformed attDir entries.
	{
		std::vector<uint8_t> p;
		AppendStr(p, "DupAtt");
		AppendU32(p, 2);
		AppendV6Entry(p, true);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 2);
		AppendAttDirNonChunked(p, 0, 8);
		AppendAttDirNonChunked(p, 0, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(16, 0), "duplicate attDir entryIndex rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "OobAtt");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 1, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(8, 0), "out-of-range attDir entryIndex rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "UnflaggedAtt");
		AppendU32(p, 1);
		AppendV6Entry(p, false);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 0, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(8, 0), "attDir targeting hasAttachment=false entry rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "MissingAttDir");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 0);
		expectOpen(false, 7, p, {}, "hasAttachment=true entry missing from attDir rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "TruncTrailer");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 0, 16);
		expectOpen(false, 7, p, std::vector<uint8_t>(8, 0), "truncated trailer rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "ExtraTrailer");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 0, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(12, 0), "extra unreferenced trailer bytes rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "BadChunkCount");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirChunked(p, 0, 2, 4096, 10);
		expectOpen(false, 7, p, std::vector<uint8_t>(74, 0), "chunked attDir with wrong chunkCount rejected");
	}
	{
		std::vector<uint8_t> p;
		AppendStr(p, "ZeroPlainNonZeroChunk");
		AppendU32(p, 1);
		AppendV6Entry(p, true);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirChunked(p, 0, 1, 4096, 0);
		expectOpen(false, 7, p, std::vector<uint8_t>(32, 0), "chunked attDir plainSize=0 with chunkCount=1 rejected");
	}

	LockVault(keySrc);
}

static void TestPrivateStagingAndV8Subkeys()
{
	printf("[Private staging DACL & v8 HKDF subkeys]\n");
	std::wstring path = TempPath(L"v8_subkeys.mcsnv");
	std::wstring srcPath = TempPath(L"v8_src.bin");
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);

	std::vector<uint8_t> plain = { 'S', 'u', 'b', 'k', 'e', 'y', '-', 'T', 'e', 's', 't', '!' };
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(plain.data(), 1, plain.size(), f); fclose(f); }
	}

	Vault v;
	const std::wstring pw = L"StrongV8TestPassphrase!";
	Check(CreateVault(path, L"V8 Test", pw, &v), "CreateVault for v8 test succeeds");
	Check(v.formatVersion == 9, "New vault formatVersion is 9");

	// Derived-key attachment (v8).
	VaultEntry eDerived;
	eDerived.title = L"Derived";
	eDerived.type = 2;
	eDerived.fileName = L"derived.bin";
	Check(GenerateRandomBytes(eDerived.fileId, 16), "derived fileId generated");
	Check(EncryptAttachmentFile(v, srcPath, eDerived.fileId, 16, eDerived),
		  "EncryptAttachmentFile(Vault&) succeeds");
	Check(eDerived.usesDerivedKey, "Vault-aware EncryptAttachmentFile sets usesDerivedKey=true");

	// Verify staging directory & file hardening (Finding #1).
	if (eDerived.fileStorage && !eDerived.fileStorage->tempPath.empty())
	{
		const std::wstring& sp = eDerived.fileStorage->tempPath;
		Check(sp.find(L"MCSN_Vault_Stage_") != std::wstring::npos,
			  "stage file resides in per-user MCSN_Vault_Stage_<SID> dir");
		Check(eDerived.fileStorage->lifetimeHandle != INVALID_HANDLE_VALUE,
			  "stage file holds delete-on-close lifetime handle");
		DWORD attrs = GetFileAttributesW(sp.c_str());
		Check(attrs != INVALID_FILE_ATTRIBUTES, "stage file exists");
		Check((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0, "stage file is not a reparse point");
		Check((attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0, "stage file has NOT_CONTENT_INDEXED");

		size_t slash = sp.find_last_of(L"\\/");
		std::wstring stageDir = sp.substr(0, slash);
		DWORD dirAttrs = GetFileAttributesW(stageDir.c_str());
		Check(dirAttrs != INVALID_FILE_ATTRIBUTES && (dirAttrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
			  "staging directory exists and is not a reparse point");

		PACL dacl = nullptr;
		PSECURITY_DESCRIPTOR sd = nullptr;
		DWORD secErr = GetNamedSecurityInfoW(stageDir.c_str(), SE_FILE_OBJECT,
			DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd);
		Check(secErr == ERROR_SUCCESS && dacl != nullptr, "staging directory DACL readable");
		if (secErr == ERROR_SUCCESS && sd)
		{
			SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
			DWORD rev = 0;
			GetSecurityDescriptorControl(sd, &ctrl, &rev);
			Check((ctrl & SE_DACL_PROTECTED) != 0, "staging directory DACL is protected (no inheritance)");
			Check(dacl->AceCount == 1, "staging directory DACL grants access to exactly 1 SID");
			LocalFree(sd);
		}
	}
	else
	{
		Check(false, "derived attachment has fileStorage->tempPath");
	}

	// Verify HKDF key binding: flipping a salt byte must break decryption of derived attachment.
	v.entries.push_back(eDerived);
	v.salt[0] ^= 0xFF;
	std::vector<uint8_t> decBad;
	Check(!DecryptAttachment(v, 0, decBad),
		  "derived attachment fails to decrypt with modified vault salt");
	v.salt[0] ^= 0xFF;

	// Legacy raw-key attachment should auto-upgrade to v8 HKDF subkey on SaveVault.
	VaultEntry eLegacy;
	eLegacy.title = L"Legacy";
	eLegacy.type = 2;
	eLegacy.fileName = L"legacy.bin";
	Check(GenerateRandomBytes(eLegacy.fileId, 16), "legacy fileId generated");
	Check(EncryptAttachmentFile(v.key, srcPath, eLegacy.fileId, 16, eLegacy),
		  "legacy raw-key EncryptAttachmentFile succeeds");
	Check(!eLegacy.usesDerivedKey, "raw-key EncryptAttachmentFile sets usesDerivedKey=false");
	auto readStageHead = [](const std::wstring& sp, std::vector<uint8_t>& out) -> bool
	{
		HANDLE h = CreateFileW(sp.c_str(), GENERIC_READ,
							   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
							   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (h == INVALID_HANDLE_VALUE) return false;
		DWORD got = 0;
		bool ok = ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size();
		CloseHandle(h);
		return ok;
	};
	std::wstring oldStagePath = eLegacy.fileStorage ? eLegacy.fileStorage->tempPath : L"";
	std::vector<uint8_t> oldStageHead(16, 0);
	if (!oldStagePath.empty())
		Check(readStageHead(oldStagePath, oldStageHead), "read original legacy stage header");

	v.entries.push_back(eLegacy);
	Check(SaveVault(path, v), "SaveVault succeeds with derived + legacy attachments");
	Check(v.entries[1].usesDerivedKey, "SaveVault auto-upgrades legacy attachment to usesDerivedKey=true");
	if (v.entries[1].fileStorage && !oldStagePath.empty())
	{
		Check(v.entries[1].fileStorage->tempPath != oldStagePath,
			  "auto-upgrade writes a fresh private stage file");
		std::vector<uint8_t> newStageHead(16, 0);
		Check(readStageHead(v.entries[1].fileStorage->tempPath, newStageHead),
			  "read upgraded derived stage header");
		Check(newStageHead != oldStageHead, "auto-upgrade assigns a fresh chunk nonce/ciphertext");
	}

	Vault loaded;
	Check(OpenVault(path, pw, loaded), "OpenVault succeeds on v9 vault");
	Check(loaded.formatVersion == 9, "loaded vault formatVersion is 9");
	Check(loaded.entries.size() == 2 && loaded.entries[0].usesDerivedKey && loaded.entries[1].usesDerivedKey,
		  "loaded v9 entries both have usesDerivedKey=true");
	std::vector<uint8_t> dec0, dec1;
	Check(DecryptAttachment(loaded, 0, dec0) && dec0 == plain,
		  "loaded derived attachment decrypts cleanly");
	Check(DecryptAttachment(loaded, 1, dec1) && dec1 == plain,
		  "loaded auto-upgraded attachment decrypts cleanly");

	LockVault(v);
	LockVault(loaded);
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
}

static void AppendCustomEntry(std::vector<uint8_t>& b, uint8_t type, bool hasAttachment, uint8_t fileIdFill)
{
	b.push_back(type);
	AppendStr(b, "Entry");
	AppendStr(b, "user");
	AppendStr(b, "pass");
	AppendStr(b, "url");
	AppendStr(b, "note");
	AppendStr(b, "cat");
	AppendStr(b, hasAttachment ? "file.bin" : "");
	b.push_back(hasAttachment ? 1 : 0);
	for (int i = 0; i < 16; i++) b.push_back(fileIdFill == 0 ? 0 : (uint8_t)(fileIdFill + i));
	b.push_back(0); // favorite
	AppendU32(b, 0); // tagCount
	AppendStr(b, ""); // cardNumber
	AppendStr(b, ""); // cardholderName
	AppendStr(b, ""); // cardExpiration
	AppendStr(b, ""); // cardCvv
}

static void TestMediumHardening()
{
	printf("[Medium hardening: #7 LockVault, #8 file/stream, #13 validation/threads]\n");

	std::wstring basePath = TempPath(L"med_base.mcsnv");
	std::wstring testPath = TempPath(L"med_case.mcsnv");
	std::wstring srcPath = TempPath(L"med_src.bin");
	std::wstring outPath = TempPath(L"med_out.bin");
	const std::wstring pw = L"medium-hardening-pw!";
	DeleteFileIfExists(basePath);
	DeleteFileIfExists(testPath);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);

	Vault keySrc;
	Check(CreateVault(basePath, L"MedBase", pw, &keySrc), "CreateVault for medium hardening tests");
	DeleteFileIfExists(basePath);

	auto expectOpen = [&](bool want, uint32_t ver, const std::vector<uint8_t>& payload,
						  const std::vector<uint8_t>& trailer, const char* label) {
		DeleteFileIfExists(testPath);
		Check(WriteCraftedVault(testPath, keySrc, ver, payload, trailer), label);
		Vault out;
		bool got = OpenVault(testPath, pw, out);
		Check(got == want, label);
		LockVault(out);
		DeleteFileIfExists(testPath);
	};

	// #13: reject e.type > 3
	{
		std::vector<uint8_t> p;
		AppendStr(p, "BadType");
		AppendU32(p, 1);
		AppendCustomEntry(p, 4, false, 1);
		AppendEmptySectionsAndAttDir(p, 0);
		expectOpen(false, 7, p, {}, "e.type > 3 rejected");
	}
	// #13: reject all-zero fileId on attachment entry
	{
		std::vector<uint8_t> p;
		AppendStr(p, "ZeroFileId");
		AppendU32(p, 1);
		AppendCustomEntry(p, 0, true, 0);
		AppendEmptySectionsAndAttDir(p, 1);
		AppendAttDirNonChunked(p, 0, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(8, 0x11), "all-zero fileId rejected");
	}
	// #13: reject duplicate fileId across two attachment entries
	{
		std::vector<uint8_t> p;
		AppendStr(p, "DupFileId");
		AppendU32(p, 2);
		AppendCustomEntry(p, 0, true, 1);
		AppendCustomEntry(p, 0, true, 1);
		AppendEmptySectionsAndAttDir(p, 2);
		AppendAttDirNonChunked(p, 0, 8);
		AppendAttDirNonChunked(p, 1, 8);
		expectOpen(false, 7, p, std::vector<uint8_t>(16, 0x22), "duplicate fileId rejected");
	}
	// #13: accept distinct non-zero fileIds across two attachment entries
	{
		std::vector<uint8_t> p;
		AppendStr(p, "DistinctFileId");
		AppendU32(p, 2);
		AppendCustomEntry(p, 0, true, 1);
		AppendCustomEntry(p, 0, true, 0x20);
		AppendEmptySectionsAndAttDir(p, 2);
		AppendAttDirNonChunked(p, 0, 8);
		AppendAttDirNonChunked(p, 1, 8);
		expectOpen(true, 7, p, std::vector<uint8_t>(16, 0x33), "distinct non-zero fileIds accepted");
	}

	// #13: EncryptAttachmentFile rejects aadLen != 16; #8: rejects directory path
	std::vector<uint8_t> sample = { 'H', 'e', 'l', 'l', 'o', 'M', 'C', 'S', 'N' };
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(sample.data(), 1, sample.size(), f); fclose(f); }
	}
	{
		VaultEntry badAad;
		uint8_t shortAad[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
		Check(!EncryptAttachmentFile(keySrc.key, srcPath, shortAad, 8, badAad),
			  "EncryptAttachmentFile rejects aadLen != 16");
		uint8_t goodAad[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
		wchar_t tmpDir[MAX_PATH] = {};
		GetTempPathW(MAX_PATH, tmpDir);
		Check(!EncryptAttachmentFile(keySrc.key, tmpDir, goodAad, 16, badAad),
			  "EncryptAttachmentFile rejects directory source path");
	}

	// #8: DecryptAttachmentToFile rejects directory path and plainSize mismatch
	{
		Vault v;
		Check(CreateVault(testPath, L"StreamCheck", pw, &v), "CreateVault for stream check");
		VaultEntry e;
		e.type = 2;
		e.title = L"chunked.bin";
		e.hasAttachment = true;
		Check(GenerateRandomBytes(e.fileId, 16), "generate fileId");
		Check(EncryptAttachmentFile(v, srcPath, e.fileId, 16, e), "EncryptAttachmentFile(Vault) succeeds");
		v.entries.push_back(e);
		Check(SaveVault(testPath, v), "SaveVault with chunked entry succeeds");

		wchar_t tmpDir[MAX_PATH] = {};
		GetTempPathW(MAX_PATH, tmpDir);
		Check(!DecryptAttachmentToFile(v, 0, tmpDir), "DecryptAttachmentToFile rejects directory dest path");

		// Mutate expected plainSize so decrypted total disagrees.
		uint64_t savedPlainSize = v.entries[0].fileStorage->plainSize;
		v.entries[0].fileStorage->plainSize = savedPlainSize + 1;
		Check(!DecryptAttachmentToFile(v, 0, outPath), "DecryptAttachmentToFile rejects plainSize mismatch");
		v.entries[0].fileStorage->plainSize = savedPlainSize;
		Check(DecryptAttachmentToFile(v, 0, outPath), "DecryptAttachmentToFile succeeds when plainSize matches");

		// #7: verify LockVault clears metadata, categories, params, salt, key, and unlocked flag.
		v.folders.push_back(L"Folder1");
		v.passwordCategories.push_back(L"PwCat");
		v.noteCategories.push_back(L"NoteCat");
		v.cardCategories.push_back(L"CardCat");
		v.tags.push_back(L"Tag1");
		LockVault(v);
		Check(!v.unlocked && v.name.empty() && v.entries.empty() &&
			  v.folders.empty() && v.passwordCategories.empty() &&
			  v.noteCategories.empty() && v.cardCategories.empty() &&
			  v.tags.empty() && v.tCost == 0 && v.mCost == 0 &&
			  v.lanes == 0 && v.threads == 0 && v.formatVersion == 0,
			  "LockVault clears all vault metadata, params, and entries");
		bool saltZero = true;
		for (uint8_t b : v.salt) if (b != 0) saltZero = false;
		Check(saltZero, "LockVault zeroes salt");
	}

	// #13: verify Argon2id threads != lanes (threads=2, lanes=4) round-trip via OpenVault
	{
		Vault tv;
		Check(CreateVault(testPath, L"ThreadsTest", pw, &tv), "CreateVault for threads=2, lanes=4 test");
		tv.threads = 2;
		tv.lanes = 4;
		Check(SaveVault(testPath, tv), "SaveVault with threads=2, lanes=4 succeeds");
		LockVault(tv);

		Vault reopened;
		Check(OpenVault(testPath, pw, reopened), "OpenVault succeeds with threads=2, lanes=4");
		Check(reopened.threads == 2 && reopened.lanes == 4, "threads=2 and lanes=4 preserved on reopen");
		LockVault(reopened);
	}

	LockVault(keySrc);
	DeleteFileIfExists(testPath);
	DeleteFileIfExists(srcPath);
	DeleteFileIfExists(outPath);
}

static void TestTimestampsAndChangeMasterPassword()
{
	printf("[Timestamps round-trip & ChangeVaultMasterPassword]\n");
	std::wstring path = TempPath(L"v9_change_pw.mcsnv");
	std::wstring srcPath = TempPath(L"v9_att.bin");
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);

	const std::vector<uint8_t> attPlain = { 'V', '9', '-', 'A', 't', 't', 'a', 'c', 'h', '!' };
	{
		FILE* f = nullptr;
		_wfopen_s(&f, srcPath.c_str(), L"wb");
		if (f) { fwrite(attPlain.data(), 1, attPlain.size(), f); fclose(f); }
	}

	const std::wstring oldPw = L"OldMasterPassphrase!1";
	const std::wstring newPw = L"NewMasterPassphrase!2";
	Vault v;
	Check(CreateVault(path, L"V9 Test", oldPw, &v), "CreateVault succeeds");

	uint64_t now = CurrentFileTimeUint64();
	Check(now > 0, "CurrentFileTimeUint64 returns non-zero timestamp");
	Check(!FormatVaultTimestamp(now).empty(), "FormatVaultTimestamp formats non-zero timestamp");
	Check(FormatVaultTimestamp(0).empty(), "FormatVaultTimestamp returns empty for 0");

	VaultEntry pwEntry;
	pwEntry.type = 0;
	pwEntry.title = L"Email";
	pwEntry.username = L"alice@example.com";
	pwEntry.password = L"secret-pw";
	pwEntry.createdAt = now - 10000000ULL;
	pwEntry.modifiedAt = now;
	v.entries.push_back(pwEntry);

	VaultEntry fileEntry;
	fileEntry.type = 2;
	fileEntry.title = L"doc.bin";
	fileEntry.fileName = L"doc.bin";
	fileEntry.category = L"Docs";
	fileEntry.createdAt = now - 50000000ULL;
	fileEntry.modifiedAt = now - 20000000ULL;
	Check(GenerateRandomBytes(fileEntry.fileId, 16), "fileId generated");
	Check(EncryptAttachmentFile(v, srcPath, fileEntry.fileId, 16, fileEntry), "attachment encrypted");
	v.entries.push_back(fileEntry);

	FolderTimestamp ft;
	ft.path = L"Docs";
	ft.createdAt = now - 60000000ULL;
	ft.modifiedAt = now - 10000000ULL;
	v.folderTimestamps.push_back(ft);

	Check(SaveVault(path, v), "SaveVault persists v9 timestamps and attachment");

	uint8_t oldSalt[16];
	memcpy(oldSalt, v.salt, 16);

	std::wstring err;
	Check(!ChangeVaultMasterPassword(path, v, L"WrongPassword123!", newPw, &err),
		  "ChangeVaultMasterPassword rejects wrong current password");
	Check(!err.empty(), "error message set on wrong current password");

	err.clear();
	Check(!ChangeVaultMasterPassword(path, v, oldPw, L"short", &err),
		  "ChangeVaultMasterPassword rejects weak new password");
	Check(memcmp(v.salt, oldSalt, 16) == 0, "failed password change leaves vault salt intact");

	err.clear();
	Check(ChangeVaultMasterPassword(path, v, oldPw, newPw, &err),
		  "ChangeVaultMasterPassword succeeds with valid credentials");
	Check(memcmp(v.salt, oldSalt, 16) != 0, "password change rotates vault salt");

	std::vector<uint8_t> liveDec;
	Check(DecryptAttachment(v, 1, liveDec) && liveDec == attPlain,
		  "live vault attachment still decrypts after password change");

	Vault reopenedOld;
	Check(!OpenVault(path, oldPw, reopenedOld), "old password no longer opens vault");

	Vault reopenedNew;
	Check(OpenVault(path, newPw, reopenedNew), "new password opens vault");
	Check(reopenedNew.formatVersion == 9, "reopened vault formatVersion is 9");
	Check(reopenedNew.entries.size() == 2, "reopened vault has 2 entries");
	if (reopenedNew.entries.size() == 2)
	{
		Check(reopenedNew.entries[0].createdAt == pwEntry.createdAt &&
			  reopenedNew.entries[0].modifiedAt == pwEntry.modifiedAt,
			  "password entry timestamps round-trip");
		Check(reopenedNew.entries[1].createdAt == fileEntry.createdAt &&
			  reopenedNew.entries[1].modifiedAt == fileEntry.modifiedAt,
			  "file entry timestamps round-trip");
	}
	Check(reopenedNew.folderTimestamps.size() == 1 &&
		  reopenedNew.folderTimestamps[0].path == L"Docs" &&
		  reopenedNew.folderTimestamps[0].createdAt == ft.createdAt &&
		  reopenedNew.folderTimestamps[0].modifiedAt == ft.modifiedAt,
		  "folder timestamps round-trip");

	std::vector<uint8_t> dec;
	Check(DecryptAttachment(reopenedNew, 1, dec) && dec == attPlain,
		  "reopened vault attachment decrypts cleanly after password change");

	LockVault(v);
	LockVault(reopenedOld);
	LockVault(reopenedNew);
	DeleteFileIfExists(path);
	DeleteFileIfExists(srcPath);
}

static void TestKdbxExport()
{
	printf("[KDBX v4.1 Export]\n");
	Vault v;
	v.name = L"TestVault";
	uint64_t now = CurrentFileTimeUint64();

	VaultEntry pw;
	pw.type = 0;
	pw.title = L"Email <Work>";
	pw.username = L"alice@example.com";
	pw.password = L"S3cr3t!P@ss&word";
	pw.url = L"https://mail.example.com";
	pw.note = L"Line 1\r\nLine 2 & <tag>";
	pw.category = L"Work";
	pw.createdAt = now;
	pw.modifiedAt = now;
	v.entries.push_back(pw);

	VaultEntry note;
	note.type = 1;
	note.title = L"Recovery Note";
	note.note = L"Code A\nCode B";
	note.category = L"Personal";
	note.createdAt = now;
	note.modifiedAt = now;
	v.entries.push_back(note);

	VaultEntry card;
	card.type = 3;
	card.title = L"Visa Card";
	card.cardNumber = L"4111-1111-1111-1111";
	card.cardholderName = L"Alice Smith";
	card.cardExpiration = L"12/29";
	card.cardCvv = L"123";
	card.note = L"Backup card";
	card.category = L"Finance";
	card.createdAt = now;
	card.modifiedAt = now;
	v.entries.push_back(card);

	const uint8_t types[3] = { 0, 1, 3 };
	const wchar_t* fileNames[3] = { L"pw.kdbx", L"notes.kdbx", L"cards.kdbx" };
	for (int i = 0; i < 3; ++i)
	{
		std::vector<uint8_t> kdbx;
		size_t count = 0;
		std::wstring err;
		Check(BuildKdbxV41(v, types[i], L"KdbxTestPass!2026", kdbx, count, err), "BuildKdbxV41 succeeds");
		Check(count == 1, "BuildKdbxV41 exports exactly 1 matching entry");
		Check(kdbx.size() > 160, "BuildKdbxV41 output has realistic size");

		// Verify KDBX 4.1 magic + version header (little-endian)
		const uint8_t expectedPrefix[12] = {
			0x03, 0xD9, 0xA2, 0x9A,
			0x67, 0xFB, 0x4B, 0xB5,
			0x01, 0x00, 0x04, 0x00
		};
		Check(kdbx.size() >= 12 && memcmp(kdbx.data(), expectedPrefix, 12) == 0,
			  "KDBX header matches magic and v4.1 version");

		std::wstring outPath = TempPath(fileNames[i]);
		Check(ExportVaultCategoryToKdbx(v, types[i], L"KdbxTestPass!2026", outPath, count, err),
			  "ExportVaultCategoryToKdbx writes file atomically");
		Check(count == 1, "ExportVaultCategoryToKdbx reports 1 entry");
		Check(HasProtectedCurrentUserOnlyDacl(outPath),
			  "ExportVaultCategoryToKdbx applies protected current-user-only DACL");
		DeleteFileIfExists(outPath);
	}

	// Reject empty password, short password (<12 chars), and unsupported entry type (Files = 2).
	std::vector<uint8_t> bad;
	size_t badCount = 0;
	std::wstring badErr;
	Check(!BuildKdbxV41(v, 0, L"", bad, badCount, badErr), "BuildKdbxV41 rejects empty password");
	Check(!BuildKdbxV41(v, 0, L"ShortPass1!", bad, badCount, badErr), "BuildKdbxV41 rejects password shorter than 12 chars");
	Check(!BuildKdbxV41(v, 2, L"ValidPass123", bad, badCount, badErr), "BuildKdbxV41 rejects Files entry type");
}

static void TestCloneAttachmentEntry()
{
	printf("[CloneAttachmentEntry & duplicate fileId SaveVault guard]\n");
	std::wstring vaultPath = TempPath(L"clone_att.mcsnv");
	std::wstring srcFile = TempPath(L"clone_src.bin");
	DeleteFileIfExists(vaultPath);
	DeleteFileIfExists(srcFile);

	std::vector<uint8_t> payload(64 * 1024 + 137);
	for (size_t i = 0; i < payload.size(); ++i)
		payload[i] = (uint8_t)((i * 37 + 11) & 0xFF);
	{
		HANDLE h = CreateFileW(srcFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		Check(h != INVALID_HANDLE_VALUE, "created clone test source file");
		DWORD written = 0;
		Check(WriteFile(h, payload.data(), (DWORD)payload.size(), &written, nullptr) && written == payload.size(),
			  "wrote clone test source file");
		CloseHandle(h);
	}

	Vault v;
	Check(CreateVault(vaultPath, L"CloneVault", L"StrongMasterPass!2026", &v), "CreateVault for clone test");

	VaultEntry orig;
	orig.type = 2;
	orig.title = L"sample.bin";
	orig.fileName = L"sample.bin";
	orig.category = L"Docs";
	Check(GenerateRandomBytes(orig.fileId, sizeof(orig.fileId)), "generated original fileId");
	Check(EncryptAttachmentFile(v, srcFile, orig.fileId, sizeof(orig.fileId), orig),
		  "EncryptAttachmentFile succeeded for clone test");
	DeleteFileIfExists(srcFile);

	VaultEntry cloned;
	Check(CloneAttachmentEntry(v, orig, cloned), "CloneAttachmentEntry succeeded");
	Check(cloned.hasAttachment, "cloned entry has attachment");
	Check(memcmp(cloned.fileId, orig.fileId, 16) != 0, "cloned entry has distinct fileId");
	bool nonZero = false;
	for (uint8_t b : cloned.fileId) if (b != 0) nonZero = true;
	Check(nonZero, "cloned fileId is non-zero");
	Check(cloned.fileStorage && orig.fileStorage && cloned.fileStorage->tempPath != orig.fileStorage->tempPath,
		  "cloned chunked attachment has independent staging file");
	cloned.category = L"Copy";

	// Deliberately saving duplicate fileIds must fail instead of writing an unopenable vault.
	{
		Vault dup;
		dup.name = v.name;
		dup.unlocked = true;
		memcpy(dup.salt, v.salt, sizeof(dup.salt));
		memcpy(dup.key, v.key, sizeof(dup.key));
		dup.entries.push_back(orig);
		dup.entries.push_back(orig);
		std::wstring dupPath = TempPath(L"clone_dup_reject.mcsnv");
		DeleteFileIfExists(dupPath);
		Check(!SaveVault(dupPath, dup), "SaveVault rejects duplicate attachment fileIds");
		Check(GetFileAttributesW(dupPath.c_str()) == INVALID_FILE_ATTRIBUTES,
			  "rejected duplicate-fileId SaveVault creates no output file");
		DeleteFileIfExists(dupPath);
	}

	v.entries.push_back(orig);
	v.entries.push_back(cloned);
	Check(SaveVault(vaultPath, v), "SaveVault succeeds with original and cloned attachments");
	LockVault(v);

	Vault reopened;
	Check(OpenVault(vaultPath, L"StrongMasterPass!2026", reopened), "OpenVault succeeds after Copy/Paste clone");
	Check(reopened.entries.size() == 2, "reopened vault has 2 entries");
	std::vector<uint8_t> pt0, pt1;
	Check(DecryptAttachment(reopened, 0, pt0) && DecryptAttachment(reopened, 1, pt1),
		  "both original and cloned attachments decrypt");
	Check(pt0 == payload && pt1 == payload, "both decrypted attachments match original payload");
	LockVault(reopened);
	DeleteFileIfExists(vaultPath);
}

int main()
{
	setvbuf(stdout, nullptr, _IONBF, 0);
	printf("MCSN Passwords core tests\n=========================\n");
	TestRandomBytes();
	TestPasswordGenerator();
	TestUtf8RoundTrip();
	TestVaultRoundTrip();
	TestAttachmentIndexIndependence();
	TestChunkedAttachmentRoundTrip();
	TestProgressCallbacks();
	TestRejectsOutOfRangeKdfParams();
	TestPasswordUnicodeNormalization();
	TestLockWipesSecrets();
	TestCreditCardRoundTrip();
	TestVaultFileSecurity();
	TestFormatVersionBoundsAndAttDir();
	TestPrivateStagingAndV8Subkeys();
	TestMediumHardening();
	TestTimestampsAndChangeMasterPassword();
	TestKdbxExport();
	TestCloneAttachmentEntry();

	printf("=========================\n");
	printf("%d checks, %d failure(s)\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
