# MCSN Vault

A portable Windows password manager written in C++ with a native Win32 UI.
No installation, no network access, and no telemetry — all vault data stays
on the local machine.

## Features

- Encrypted vaults using **Argon2id** key derivation and **AES-256-GCM**
  authenticated encryption
- Passwords, notes, files, and credit cards, organized into folders and
  categories
- Built-in password and passphrase generator using the OS CSPRNG
- KeePass **KDBX v4.1** export
- Auto-lock after inactivity, clipboard clearing, and secure memory wiping
- Portable single-executable build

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
