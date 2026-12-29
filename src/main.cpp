// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// main.cpp - MCSN Passwords entry point
// Portable Windows password manager - no installation required
// No network, no telemetry, no user profile dependency

#include <windows.h>
#include <shellapi.h>
#include "VaultUI.h"

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR)
{
	// No network, no telemetry, no user profile dependency
	// All data stays on the user's machine

	// Set up DPI awareness for crisp rendering
	SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_V2);

	// Register window class
	WNDCLASSEXW wc = {};
	wc.cbSize = sizeof(wc);
	wc.style = CS_HREDRAW | CS_VREDRAW;
	wc.lpfnWndProc = VaultUI::WndProc;
	wc.hInstance = hInstance;
	wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
	wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
	wc.lpszClassName = L"MCSNPasswordsWindow";
	wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);

	if (!RegisterClassExW(&wc))
		return 1;

	// Create main window
	HWND hwnd = CreateWindowExW(
		0, L"MCSNPasswordsWindow", L"MCSN Vault v.01",
		WS_OVERLAPPEDWINDOW,
		CW_USEDEFAULT, CW_USEDEFAULT, 1000, 700,
		nullptr, nullptr, hInstance, nullptr);

	if (!hwnd)
		return 1;

	// Initialize UI
	VaultUI::Init(hwnd);

	// Message loop
	MSG msg;
	while (GetMessage(&msg, nullptr, 0, 0))
	{
		TranslateMessage(&msg);
		DispatchMessage(&msg);
	}

	// Cleanup
	VaultUI::Shutdown();

	return (int)msg.wParam;
}
