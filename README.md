# MCSN Vault

Take complete control of your sensitive files, passwords, secure notes, and payment cards with MCSN Vault — a lightweight, native Windows Win32 application engineered from the ground up for 100% offline privacy.

With zero cloud dependencies, zero telemetry, and zero network code, your data never leaves your hands. Drop the single, statically linked portable executable onto any drive or USB stick and run it instantly — no installation, no admin rights, and no background services required.

> **Note:** Download the latest prebuilt version from the **Releases** section.

## Security & Cryptography

- **Modern Authenticated Encryption:** Protected by **Argon2id (v1.3)** key derivation (64 MiB, 3 passes, 4 lanes with Unicode NFKC normalization) and **AES-256-GCM** encryption, with HKDF-SHA256 domain-separated subkeys for metadata and individual attachments.
- **Tamper-Resistant Vault Format:** Full header authentication via GCM AAD, encrypted attachment directory, and 4 KiB metadata padding to obscure vault structure and size.
- **True Master Password Rotation:** Changing your master password generates a new salt, derives a new key, and atomically re-encrypts all vault metadata and attachments — preserving your original vault if anything fails.
- **Zero Knowledge by Design:** Your master password is never stored anywhere. There is no backdoor and no recovery key — only you can unlock your vault.
- **Hardened Windows Binary:** Built with ASLR (`/DYNAMICBASE`, `/HIGHENTROPYVA`), DEP (`/NXCOMPAT`), Control Flow Guard (`/GUARD:CF`), static runtime (`/MT`), and strict System32-only DLL loading (`/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories`) to defend against DLL planting on portable media.

## All-in-One Encrypted Storage

- **Encrypted Files & Folders:** Store files of virtually any size using 4 MB chunked streaming AES-256-GCM encryption — multi-gigabyte files never have to fit in RAM. Organize with nested folders, upload entire directories, copy/cut/paste, and preview images or text right inside the app without writing plaintext to disk. External file opens use private, non-indexed, delete-on-close session temp directories with executable-type safety warnings and explicit host-disk notices.
- **Password Manager:** Keep logins, usernames, passwords, URLs, notes, and categories organized with one-click copy, show/hide toggles, and safe-scheme link launching.
- **Secure Notes:** Store private notes with clickable URL detection, categories, and timestamps.
- **Payment Card Protection:** Card numbers (last 4 only), cardholder names, expiration dates, and CVVs are masked in the UI — plaintext card data is never placed inside viewer text controls — with one-click copy buttons for each field.

## Privacy & Session Defenses

- **Smart Clipboard Protection:** Copied secrets are automatically excluded from Windows Clipboard History (Win+V), Cloud Clipboard, and clipboard monitors (failing closed if protection cannot be verified), scrubbed from memory before clearing, and auto-cleared on a configurable timeout.
- **Memory & Session Hygiene:** Decrypted data exists in memory only while unlocked and is scrubbed with `SecureZeroMemory` on lock, dialog close, and exit, paired with customizable inactivity auto-lock, best-effort `VirtualLock` on the active vault key, and escalating failed-unlock delays.
- **Built-in CSPRNG Password & Passphrase Generator:** Powered by Windows' `BCryptGenRandom` with unbiased rejection sampling — generate random passwords or 6-word passphrases from a 2,048-word dictionary, complete with a live strength meter.

## Portable, Fast & Interoperable

- **Encrypted KeePass Export:** Export your passwords, notes, or credit cards to standard KeePass **KDBX v4.1** files (Argon2id + AES-256-CBC + HMAC-SHA256 + ChaCha20 inner stream).
- **Backup & CSV Support:** Atomic `.mcsnv` vault backups plus per-tab CSV import/export (with clear unencrypted-file warnings).
- **Clean Native Productivity:** Instant search (`Ctrl+F` / `Esc`), column sorting, category management, multi-select context menus, keyboard shortcuts, and full Unicode support — running natively on Windows with minimal footprint.

Simple. Fast. Strictly Private. Take back ownership of your digital life with MCSN Vault.

## Building

### Visual Studio

Open `MCSN Passwords.sln` (or `MCSN Passwords.slnx`) in Visual Studio 2026
(or Visual Studio 2022 after retargeting from platform toolset `v145`)
with the **Desktop development with C++** workload, select `Release | x64`,
and build. The output is `MCSN Vault.exe`.

### Command line

Run `build.bat` from a Developer Command Prompt (or any prompt — the script
locates the Visual Studio toolchain itself using `vswhere.exe`). The script
builds `bin\Release\MCSN Vault.exe`.

## Tests

- `test\build_tests.bat` builds the headless core test suite
  (`test\core_tests.exe`).
- `test\ui_tests.cs`, `test\sort_tests.cs`, and `test\multiselect_tests.cs` are
  C# UI automation harnesses that drive the built `MCSN Vault.exe`.

## Project layout

| Path | Description |
|---|---|
| `MCSN Passwords.cpp` | Win32 UI and application logic |
| `vault.cpp` / `vault.h` | Vault format, encryption, and storage |
| `kdbx_export.cpp` / `kdbx_export.h` | KDBX v4.1 export |
| `password_generator.cpp` / `password_generator.h` | Password/passphrase generator |
| `argon2/` | Bundled Argon2 reference implementation |
| `test/` | Core and UI tests |

## Security notes

This software is provided as-is and has not undergone an independent security
audit. Review the code before trusting it with sensitive data.

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).
Third-party attributions are listed in [NOTICE](NOTICE).
