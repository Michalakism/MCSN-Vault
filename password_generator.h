// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#pragma once
#include <string>
#include <vector>
#include <cstdint>

// Password generator using OS CSPRNG
namespace PasswordGenerator
{
	// Character sets
	const std::wstring Uppercase = L"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	const std::wstring Lowercase = L"abcdefghijklmnopqrstuvwxyz";
	const std::wstring Digits = L"0123456789";
	const std::wstring Symbols = L"!@#$%^&*()-_=+[]{};:,.<>?/";

	// Minimum password length
	const int MinLength = 20;

	// Upper bound accepted by Generate (keeps the UI from asking for absurd sizes)
	const int MaxLength = 256;

	// Generate a random password
	// length: desired length (minimum 20)
	// useUpper, useLower, useDigits, useSymbols: character set flags
	std::wstring Generate(int length, bool useUpper, bool useLower,
						  bool useDigits, bool useSymbols);

	// Generate a passphrase from randomly selected words
	// wordCount: number of words (minimum 4)
	std::wstring GeneratePassphrase(int wordCount);

	// Estimate password strength (0-100)
	int EstimateStrength(const std::wstring& password);
}
