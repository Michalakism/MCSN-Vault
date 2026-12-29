// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// MCSN Vault - Portable Windows Password Manager
//
// Encrypted vaults using Argon2id key derivation + AES-256-GCM encryption.
// Portable: runs without installation, works offline, no network.
//
// Security:
//   - Master password is never stored.
//   - All vault content (names, notes, files) is encrypted.
//   - Atomic writes preserve the original vault on failure.
//   - Sensitive memory is zeroed on lock/close.
//   - Clipboard is cleared after a configurable timeout.
//   - Vault auto-locks after configurable inactivity.
//
// Practical limits (documented, not arbitrary):
//   - Attachments are encrypted in 4 MB chunks and streamed through private
//     temp files, so multi-gigabyte files never need to fit in memory.
//   - Vault file size is limited by the file system (NTFS: 16 EB).
//   - Attachment size is limited by available disk space.
//   - No fixed application-level limits on entry count or attachment size.

#include "framework.h"
#include "vault.h"
#include "kdbx_export.h"
#include "password_generator.h"
#include "Resource.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <ctime>
#include <cmath>
#include <functional>
#include <cwctype>
#include <utility>
#include <algorithm>
#include <unordered_set>
#include <objidl.h>
#include <gdiplus.h>
#include <richedit.h>
#include <sddl.h>
#include <wtsapi32.h>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "msimg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wtsapi32.lib")

//
//  GLOBAL STATE
//
static HINSTANCE g_hInstance = nullptr;
static HWND g_hMainWnd = nullptr;
static HWND g_hListCtrl = nullptr;
static HWND g_hStatus = nullptr;
static Vault g_vault;
static bool g_vaultOpen = false;
static uint64_t g_vaultLockGeneration = 0;
static std::vector<HWND> g_openModalDialogs;
static std::wstring g_vaultPath;
static UINT_PTR g_clipboardTimer = 0;
static bool g_clipboardHasSecret = false;
static UINT_PTR g_inactivityTimer = 0;
static int g_inactivityMinutes = 5;
static bool g_sessionNotificationRegistered = false;
static int g_clipboardTimeoutSeconds = 30;
static bool g_confirmOverwriteOnUpload = true;
static int g_selectedEntry = -1;
// Column sorting for the main list: -1 = unsorted (insertion order).
static int g_sortColumn = -1;
static bool g_sortAscending = true;
static HWND g_hFolderCombo = nullptr;
static int g_folderFilterIndex = 0; // 0 = All Categories
static HWND g_hUpButton = nullptr;
static HWND g_hFolderPath = nullptr;
static HWND g_hSearchLabel = nullptr;
static HWND g_hClearSearchBtn = nullptr;
static std::wstring g_searchQuery; // empty = no active search filter
static std::wstring g_currentFolder; // Files tab: empty = root
static std::vector<std::wstring> g_tempFiles; // legacy temp paths, removed on exit
static std::vector<HANDLE> g_tempHandles;     // delete-on-close decrypted temp files
static std::wstring g_sessionTempDir;         // private per-session temp directory
static HANDLE g_sessionTempDirHandle = INVALID_HANDLE_VALUE;

// In-app clipboard for Files tab Copy/Cut/Paste. Holds copies of the vault
// entries (and folder paths) so pasted items are independent of the originals.
struct FileClipboard
{
    bool active = false;
    bool isCut = false;
    std::wstring sourceFolder;
    std::vector<VaultEntry> entries;       // standalone selected file entries
    std::vector<VaultEntry> folderEntries; // file entries copied from selected folders
    std::vector<std::wstring> folders;
};
static FileClipboard g_fileClipboard;

// Tabbed layout: 0 = Files, 1 = Passwords, 2 = Notes, 3 = Credit Cards
static HWND g_hTabCtrl = nullptr;
static int g_activeTab = 0;
static int g_tabHeight = 28;
static HMENU g_hImportCsvMenu = nullptr;
static HMENU g_hExportCsvMenu = nullptr;
static HMENU g_hExportKdbxMenu = nullptr;

// Controls created without WM_SETFONT fall back to the legacy "MS Shell Dlg"
// font, which has no Greek glyphs, so Greek category names rendered as boxes.
// Every control is given the system message font, which is Unicode capable.
static HFONT g_uiFont = nullptr;

//
//  FORWARD DECLARATIONS
//
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
void ShowInfo(HWND hwnd, const std::wstring& msg);
void ShowError(HWND hwnd, const std::wstring& msg);
void UpdateStatus();
void RefreshList();
int GetSelectedEntry();
bool CreateVaultDialog(HWND hwnd);
bool OpenVaultDialog(HWND hwnd);
bool ChangeMasterPasswordDialog(HWND hwnd);
bool EditEntryDialog(HWND hwnd, int entryIndex, int defaultType = 0);
bool GeneratePasswordDialog(HWND hwnd);
bool SettingsDialog(HWND hwnd);
void ExportVault(HWND hwnd);
void LockVaultAction(HWND hwnd, bool showMessage = true);
bool CopyToClipboard(HWND hwnd, const std::wstring& text);
bool ClearClipboard();
void ResetInactivityTimer();
void ImportEntriesDialog(HWND hwnd);
void ExportCsvForType(HWND hwnd, uint8_t entryType);
void ExportKdbxForType(HWND hwnd, uint8_t entryType);
void ImportCsvForType(HWND hwnd, uint8_t entryType);
void ManageCategoriesDialog(HWND hwnd);
void UploadFileDialog(HWND hwnd);
void ExportSelectedFile(HWND hwnd);
void UploadFolderAction(HWND hwnd);
void DeleteSelectedEntry(HWND hwnd);
void CopySelectedFileOrFolder(HWND hwnd);
void CutSelectedFileOrFolder(HWND hwnd);
void PasteFileClipboard(HWND hwnd);
void ClearFileClipboard();
void AddEntryForActiveTab(HWND hwnd);
void EditSelectedEntry(HWND hwnd);
void ViewSelectedEntry(HWND hwnd);
static void ShowTextViewer(HWND owner, const std::wstring& title, const std::wstring& text);
static void ShowPasswordViewer(HWND owner, const VaultEntry& e);
static void ShowNoteViewer(HWND owner, const VaultEntry& e);
static void ShowCreditCardViewer(HWND owner, const VaultEntry& e);
void UpdateTabButtons();
void LayoutMainWindow(int w, int h);
void SelectTab(int tab);
void NavigateToFolder(const std::wstring& folder);
void GoUpFolder();
void UpdateFolderBar();
void ClearSearch(bool refresh = true);

//
//  HELPERS
//

void ShowInfo(HWND hwnd, const std::wstring& msg)
{
    MessageBoxW(hwnd, msg.c_str(), L"MCSN Vault", MB_OK | MB_ICONINFORMATION);
}

void ShowError(HWND hwnd, const std::wstring& msg)
{
    MessageBoxW(hwnd, msg.c_str(), L"MCSN Vault - Error", MB_OK | MB_ICONERROR);
}

void UpdateStatus()
{
    if (!g_hStatus) return;
    std::wstring text;
    if (g_vaultOpen)
    {
        int files = 0, passwords = 0, notes = 0, cards = 0;
        for (const auto& e : g_vault.entries)
        {
            if (e.type == 2) ++files;
            else if (e.type == 1) ++notes;
            else if (e.type == 3) ++cards;
            else ++passwords;
        }
        text = L"Vault: " + g_vault.name + L" | Unlocked | " +
            std::to_wstring(passwords) + L" passwords, " +
            std::to_wstring(notes) + L" notes, " +
            std::to_wstring(cards) + L" cards, " +
            std::to_wstring(files) + L" files";
        if (!g_searchQuery.empty() && g_hListCtrl)
        {
            int matches = ListView_GetItemCount(g_hListCtrl);
            text += L" | Search: \"" + g_searchQuery + L"\" (" +
                std::to_wstring(matches) + (matches == 1 ? L" match)" : L" matches)");
        }
    }
    else
        text = L"No vault open";
    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)text.c_str());
}

// Registers a category imported from an entry or preserved from a legacy entry
// so it appears in the category filter and the Manage Categories list.
// Categories are independent per tab: password entries use
// passwordCategories, notes use noteCategories, credit cards use
// cardCategories and files use folders.
static std::vector<std::wstring>& CategoriesForType(uint8_t type)
{
    if (type == 1) return g_vault.noteCategories;
    if (type == 2) return g_vault.folders;
    if (type == 3) return g_vault.cardCategories;
    return g_vault.passwordCategories;
}

static std::vector<std::wstring>& ActiveCategories()
{
    if (g_activeTab == 0) return g_vault.folders;
    if (g_activeTab == 2) return g_vault.noteCategories;
    if (g_activeTab == 3) return g_vault.cardCategories;
    return g_vault.passwordCategories;
}

static void EnsureCategoryRegistered(const std::wstring& category, uint8_t type)
{
    if (category.empty()) return;
    auto& list = CategoriesForType(type);
    for (const auto& f : list)
    {
        if (f == category) return;
    }
    list.push_back(category);
}

// Adds any category used by an entry but missing from its tab's category list.
static void SyncCategoriesFromEntries()
{
    for (const auto& e : g_vault.entries)
        EnsureCategoryRegistered(e.category, e.type);
}

void RefreshFolderCombo()
{
    if (!g_hFolderCombo) return;
    auto& list = ActiveCategories();
    SendMessageW(g_hFolderCombo, CB_RESETCONTENT, 0, 0);
    SendMessageW(g_hFolderCombo, CB_ADDSTRING, 0, (LPARAM)L"All Categories");
    for (size_t i = 0; i < list.size(); ++i)
        SendMessageW(g_hFolderCombo, CB_ADDSTRING, 0, (LPARAM)list[i].c_str());
    if (g_folderFilterIndex > (int)list.size())
        g_folderFilterIndex = 0;
    SendMessageW(g_hFolderCombo, CB_SETCURSEL, g_folderFilterIndex, 0);
}

// Human readable size for the Files tab.
static std::wstring FormatFileSize(uint64_t bytes)
{
    wchar_t buf[64] = {};
    if (bytes < 1024)
        swprintf_s(buf, L"%llu B", (unsigned long long)bytes);
    else if (bytes < 1024ull * 1024)
        swprintf_s(buf, L"%.1f KB", bytes / 1024.0);
    else if (bytes < 1024ull * 1024 * 1024)
        swprintf_s(buf, L"%.1f MB", bytes / (1024.0 * 1024.0));
    else if (bytes < 1024ull * 1024 * 1024 * 1024)
        swprintf_s(buf, L"%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    else
        swprintf_s(buf, L"%.2f TB", bytes / (1024.0 * 1024.0 * 1024.0 * 1024.0));
    return buf;
}

// Plaintext size of an attachment, whether it is held in memory or streamed
// from the chunked on-disk store.
static uint64_t GetEntryFileSize(const VaultEntry& e)
{
    if (e.fileStorage) return e.fileStorage->plainSize;
    return e.fileSize ? e.fileSize : (uint64_t)e.fileData.size();
}

// Total attachment bytes that SaveVault has to copy when persisting the vault.
static uint64_t GetVaultSaveWork(const Vault& vault)
{
    uint64_t total = 0;
    for (const auto& e : vault.entries)
    {
        if (!e.hasAttachment) continue;
        total += GetEntryFileSize(e);
    }
    return total;
}

static void SetFolderTimestamp(const std::wstring& path, uint64_t createdAt, uint64_t modifiedAt)
{
    if (path.empty()) return;
    for (auto& ft : g_vault.folderTimestamps)
    {
        if (ft.path == path)
        {
            if (createdAt != 0) ft.createdAt = createdAt;
            if (modifiedAt != 0) ft.modifiedAt = modifiedAt;
            return;
        }
    }
    FolderTimestamp ft;
    ft.path = path;
    ft.createdAt = createdAt;
    ft.modifiedAt = modifiedAt;
    g_vault.folderTimestamps.push_back(std::move(ft));
}

static void TouchFolderModified(const std::wstring& path, uint64_t ts)
{
    if (path.empty() || ts == 0) return;
    for (auto& ft : g_vault.folderTimestamps)
    {
        if (ft.path == path)
        {
            if (ts > ft.modifiedAt) ft.modifiedAt = ts;
            return;
        }
    }
}

static void RemoveFolderTimestampsIn(const std::wstring& folder)
{
    for (size_t i = g_vault.folderTimestamps.size(); i-- > 0; )
    {
        const auto& p = g_vault.folderTimestamps[i].path;
        if (p == folder ||
            (p.size() > folder.size() &&
             p.compare(0, folder.size(), folder) == 0 &&
             p[folder.size()] == L'\\'))
        {
            g_vault.folderTimestamps.erase(g_vault.folderTimestamps.begin() + i);
        }
    }
}

static void RenameFolderTimestampsPrefix(const std::wstring& oldName, const std::wstring& newName)
{
    for (auto& ft : g_vault.folderTimestamps)
    {
        if (ft.path == oldName)
            ft.path = newName;
        else if (ft.path.size() > oldName.size() &&
                 ft.path.compare(0, oldName.size(), oldName) == 0 &&
                 ft.path[oldName.size()] == L'\\')
            ft.path = newName + ft.path.substr(oldName.size());
    }
}

static void GetFolderTimestamps(const std::wstring& fullPath, uint64_t& outCreated, uint64_t& outModified)
{
    outCreated = 0;
    outModified = 0;

    for (const auto& ft : g_vault.folderTimestamps)
    {
        if (ft.path == fullPath)
        {
            outCreated = ft.createdAt;
            outModified = ft.modifiedAt;
            break;
        }
    }

    // Aggregate timestamps from descendant file entries as fallback (created)
    // and latest modification indicator (modified).
    for (const auto& e : g_vault.entries)
    {
        if (e.type != 2) continue;
        bool inside = (e.category == fullPath) ||
                      (e.category.size() > fullPath.size() &&
                       e.category.compare(0, fullPath.size(), fullPath) == 0 &&
                       e.category[fullPath.size()] == L'\\');
        if (!inside) continue;
        if (e.createdAt != 0 && (outCreated == 0 || e.createdAt < outCreated))
            outCreated = e.createdAt;
        if (e.modifiedAt > outModified)
            outModified = e.modifiedAt;
    }
}

// The Files tab lists attachments, the Passwords tab password entries, the
// Notes tab notes and the Credit Cards tab credit cards. Entries of other
// types are hidden.
static bool EntryVisibleOnActiveTab(const VaultEntry& e)
{
    if (g_activeTab == 0) return e.type == 2;
    if (g_activeTab == 2) return e.type == 1;
    if (g_activeTab == 3) return e.type == 3;
    return e.type == 0;
}

static void SetListColumns()
{
    if (!g_hListCtrl) return;
    while (ListView_DeleteColumn(g_hListCtrl, 0)) {}

    LVCOLUMN col = {};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    if (g_activeTab == 0)
    {
        col.pszText = L"File Name";     col.cx = 240; ListView_InsertColumn(g_hListCtrl, 0, &col);
        col.pszText = L"Size";          col.cx = 90;  ListView_InsertColumn(g_hListCtrl, 1, &col);
        col.pszText = L"Folder";        col.cx = 140; ListView_InsertColumn(g_hListCtrl, 2, &col);
        col.pszText = L"Date Modified"; col.cx = 140; ListView_InsertColumn(g_hListCtrl, 3, &col);
        col.pszText = L"Date Created";  col.cx = 140; ListView_InsertColumn(g_hListCtrl, 4, &col);
    }
    else if (g_activeTab == 2)
    {
        col.pszText = L"Title";        col.cx = 180; ListView_InsertColumn(g_hListCtrl, 0, &col);
        col.pszText = L"Category";     col.cx = 120; ListView_InsertColumn(g_hListCtrl, 1, &col);
        col.pszText = L"Note";         col.cx = 230; ListView_InsertColumn(g_hListCtrl, 2, &col);
        col.pszText = L"Last Updated"; col.cx = 140; ListView_InsertColumn(g_hListCtrl, 3, &col);
    }
    else if (g_activeTab == 3)
    {
        col.pszText = L"Title";           col.cx = 170; ListView_InsertColumn(g_hListCtrl, 0, &col);
        col.pszText = L"Cardholder Name"; col.cx = 150; ListView_InsertColumn(g_hListCtrl, 1, &col);
        col.pszText = L"Expiration";      col.cx = 90;  ListView_InsertColumn(g_hListCtrl, 2, &col);
        col.pszText = L"Category";        col.cx = 120; ListView_InsertColumn(g_hListCtrl, 3, &col);
        col.pszText = L"Last Updated";    col.cx = 140; ListView_InsertColumn(g_hListCtrl, 4, &col);
    }
    else
    {
        col.pszText = L"Title";        col.cx = 180; ListView_InsertColumn(g_hListCtrl, 0, &col);
        col.pszText = L"Username";     col.cx = 140; ListView_InsertColumn(g_hListCtrl, 1, &col);
        col.pszText = L"URL";          col.cx = 170; ListView_InsertColumn(g_hListCtrl, 2, &col);
        col.pszText = L"Category";     col.cx = 120; ListView_InsertColumn(g_hListCtrl, 3, &col);
        col.pszText = L"Last Updated"; col.cx = 140; ListView_InsertColumn(g_hListCtrl, 4, &col);
    }
}

// Sentinel lParam for folder rows in the Files tab (vault indices are >= 0).
static const LPARAM kFolderRowParam = -1;

// Returns the system image list index for a folder or file icon.
static int GetShellIconIndex(const std::wstring& path, bool isFolder)
{
    SHFILEINFOW sfi = {};
    DWORD attr = isFolder ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    if (SHGetFileInfoW(path.c_str(), attr, &sfi, sizeof(sfi),
                       SHGFI_SYSICONINDEX | SHGFI_USEFILEATTRIBUTES | SHGFI_SMALLICON))
        return sfi.iIcon;
    return -1;
}

// Masks a credit card number for display, preserving only the last 4 digits
// and hiding both earlier digits and total length.
static std::wstring MaskCardNumber(const std::wstring& number)
{
    if (number.empty())
        return L"";
    std::wstring digits;
    bool hasVisible = false;
    for (wchar_t ch : number)
    {
        if (!iswspace(ch))
            hasVisible = true;
        if (ch >= L'0' && ch <= L'9')
            digits.push_back(ch);
    }
    if (!hasVisible)
        return L"";
    if (digits.size() > 4)
        return L"\u2022\u2022\u2022\u2022 " + digits.substr(digits.size() - 4);
    return L"\u2022\u2022\u2022\u2022";
}

// Masks a cardholder name by keeping only the leading character of each
// multi-character word visible.
static std::wstring MaskCardholderName(const std::wstring& name)
{
    if (name.empty())
        return L"";
    std::wstring masked;
    masked.reserve(name.size());
    bool hasVisible = false;
    bool atWordStart = true;
    for (size_t i = 0; i < name.size(); ++i)
    {
        wchar_t ch = name[i];
        if (iswspace(ch))
        {
            masked.push_back(ch);
            atWordStart = true;
        }
        else if (atWordStart)
        {
            hasVisible = true;
            bool singleCharWord = (i + 1 == name.size()) || iswspace(name[i + 1]);
            masked.push_back(singleCharWord ? L'\u2022' : ch);
            atWordStart = false;
        }
        else
        {
            hasVisible = true;
            masked.push_back(L'\u2022');
        }
    }
    return hasVisible ? masked : L"";
}

// Returns a fixed mask when an expiration date is stored.
static std::wstring MaskCardExpiration(const std::wstring& expiration)
{
    for (wchar_t ch : expiration)
    {
        if (!iswspace(ch))
            return L"\u2022\u2022/\u2022\u2022";
    }
    return L"";
}

// Returns a fixed mask when a CVV is stored (never revealing digits or length).
static std::wstring MaskCardCvv(const std::wstring& cvv)
{
    for (wchar_t ch : cvv)
    {
        if (!iswspace(ch))
            return L"\u2022\u2022\u2022";
    }
    return L"";
}

// Name shown in the first column of the Files tab: the attachment's file name
// when present, otherwise the entry title.
static std::wstring FileDisplayName(const VaultEntry& e)
{
    if (!e.fileName.empty())
    {
        size_t slash = e.fileName.find_last_of(L"\\/");
        return (slash == std::wstring::npos) ? e.fileName : e.fileName.substr(slash + 1);
    }
    return e.title.empty() ? L"(untitled)" : e.title;
}

// Inserts one row for the entry at vault index `vaultIndex`, using the column
// layout of `tab` (0 = Files, 1 = Passwords, 2 = Notes, 3 = Credit Cards).
static void InsertEntryRow(int row, size_t vaultIndex, int tab)
{
    const auto& e = g_vault.entries[vaultIndex];
    std::wstring display = (tab == 0) ? FileDisplayName(e)
                                      : (e.title.empty() ? L"(untitled)" : e.title);

    LVITEMW lvi = {};
    lvi.mask = LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE;
    lvi.iItem = row;
    lvi.pszText = const_cast<LPWSTR>(display.c_str());
    lvi.lParam = (LPARAM)vaultIndex; // vault index, independent of the visible row
    lvi.iImage = (tab == 0) ? GetShellIconIndex(e.fileName.empty() ? display : e.fileName, false) : -1;
    int idx = ListView_InsertItem(g_hListCtrl, &lvi);

    std::wstring c1, c2, c3, c4;
    if (tab == 0)
    {
        c1 = FormatFileSize(GetEntryFileSize(e));
        c2 = e.category;
        c3 = FormatVaultTimestamp(e.modifiedAt);
        c4 = FormatVaultTimestamp(e.createdAt);
    }
    else if (tab == 2)
    {
        c1 = e.category;
        c2 = e.note.empty() ? L"" : L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
        c3 = FormatVaultTimestamp(e.modifiedAt);
    }
    else if (tab == 3)
    {
        c1 = MaskCardholderName(e.cardholderName);
        c2 = MaskCardExpiration(e.cardExpiration);
        c3 = e.category;
        c4 = FormatVaultTimestamp(e.modifiedAt);
    }
    else
    {
        c1 = e.username;
        c2 = e.url;
        c3 = e.category;
        c4 = FormatVaultTimestamp(e.modifiedAt);
    }
    ListView_SetItemText(g_hListCtrl, idx, 1, const_cast<LPWSTR>(c1.c_str()));
    ListView_SetItemText(g_hListCtrl, idx, 2, const_cast<LPWSTR>(c2.c_str()));
    ListView_SetItemText(g_hListCtrl, idx, 3, const_cast<LPWSTR>(c3.c_str()));
    if (tab == 0 || tab == 1 || tab == 3)
        ListView_SetItemText(g_hListCtrl, idx, 4, const_cast<LPWSTR>(c4.c_str()));
}

// Inserts a folder row in the Files tab. `fullPath` is the folder's category
// path (e.g. "Photos\2024").
static void InsertFolderRow(int row, const std::wstring& name, const std::wstring& fullPath)
{
    LVITEMW lvi = {};
    lvi.mask = LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE;
    lvi.iItem = row;
    lvi.pszText = const_cast<LPWSTR>(name.c_str());
    lvi.lParam = kFolderRowParam;
    lvi.iImage = GetShellIconIndex(fullPath, true);
    int idx = ListView_InsertItem(g_hListCtrl, &lvi);
    ListView_SetItemText(g_hListCtrl, idx, 1, const_cast<LPWSTR>(L"<Folder>"));
    ListView_SetItemText(g_hListCtrl, idx, 2, const_cast<LPWSTR>(fullPath.c_str()));
    uint64_t createdAt = 0, modifiedAt = 0;
    GetFolderTimestamps(fullPath, createdAt, modifiedAt);
    std::wstring modStr = FormatVaultTimestamp(modifiedAt);
    std::wstring crStr = FormatVaultTimestamp(createdAt);
    ListView_SetItemText(g_hListCtrl, idx, 3, const_cast<LPWSTR>(modStr.c_str()));
    ListView_SetItemText(g_hListCtrl, idx, 4, const_cast<LPWSTR>(crStr.c_str()));
}

// Case-insensitive text comparison used for every text column.
static int CompareText(const std::wstring& a, const std::wstring& b)
{
    int r = _wcsicmp(a.c_str(), b.c_str());
    return (r < 0) ? -1 : ((r > 0) ? 1 : 0);
}

// Parses a credit card expiration (MM/YY) into a comparable YYYYMM value.
// Returns 0 when the value is empty or not in that form.
static int ParseCardExpiration(const std::wstring& expiration)
{
    int month = 0, year = 0;
    if (swscanf_s(expiration.c_str(), L"%d/%d", &month, &year) != 2)
        return 0;
    if (month < 1 || month > 12 || year < 0)
        return 0;
    return (year < 100 ? 2000 + year : year) * 100 + month;
}

// Compares two rows of the main list by the given column. Folder rows only
// exist on the Files tab; they sort before files in ascending order.
static int CompareListRows(int col, LPARAM aParam, const std::wstring& aFolderPath,
                           LPARAM bParam, const std::wstring& bFolderPath)
{
    bool aFolder = (aParam == kFolderRowParam);
    bool bFolder = (bParam == kFolderRowParam);
    if (aFolder || bFolder)
    {
        if (aFolder != bFolder)
            return aFolder ? -1 : 1;
        if (col == 0)
        {
            size_t sa = aFolderPath.find_last_of(L'\\');
            size_t sb = bFolderPath.find_last_of(L'\\');
            std::wstring na = (sa == std::wstring::npos) ? aFolderPath : aFolderPath.substr(sa + 1);
            std::wstring nb = (sb == std::wstring::npos) ? bFolderPath : bFolderPath.substr(sb + 1);
            return CompareText(na, nb);
        }
        if (col == 1)
            return 0; // every folder shows "<Folder>"
        if (col == 3 || col == 4)
        {
            uint64_t ac = 0, am = 0, bc = 0, bm = 0;
            GetFolderTimestamps(aFolderPath, ac, am);
            GetFolderTimestamps(bFolderPath, bc, bm);
            uint64_t av = (col == 3) ? am : ac;
            uint64_t bv = (col == 3) ? bm : bc;
            return (av < bv) ? -1 : ((av > bv) ? 1 : 0);
        }
        return CompareText(aFolderPath, bFolderPath);
    }

    const VaultEntry& a = g_vault.entries[(size_t)aParam];
    const VaultEntry& b = g_vault.entries[(size_t)bParam];

    if (g_activeTab == 0)
    {
        if (col == 0)
            return CompareText(FileDisplayName(a), FileDisplayName(b));
        if (col == 1)
        {
            uint64_t sa = GetEntryFileSize(a), sb = GetEntryFileSize(b);
            return (sa < sb) ? -1 : ((sa > sb) ? 1 : 0);
        }
        if (col == 3)
            return (a.modifiedAt < b.modifiedAt) ? -1 : ((a.modifiedAt > b.modifiedAt) ? 1 : 0);
        if (col == 4)
            return (a.createdAt < b.createdAt) ? -1 : ((a.createdAt > b.createdAt) ? 1 : 0);
        return CompareText(a.category, b.category);
    }
    if (g_activeTab == 2)
    {
        if (col == 0)
            return CompareText(a.title, b.title);
        if (col == 1)
            return CompareText(a.category, b.category);
        if (col == 3)
            return (a.modifiedAt < b.modifiedAt) ? -1 : ((a.modifiedAt > b.modifiedAt) ? 1 : 0);
        std::wstring na = a.note, nb = b.note;
        for (auto& ch : na)
            if (ch == L'\r' || ch == L'\n') ch = L' ';
        for (auto& ch : nb)
            if (ch == L'\r' || ch == L'\n') ch = L' ';
        return CompareText(na, nb);
    }
    if (g_activeTab == 3)
    {
        if (col == 0)
            return CompareText(a.title, b.title);
        if (col == 1)
            return CompareText(a.cardholderName, b.cardholderName);
        if (col == 2)
        {
            int ea = ParseCardExpiration(a.cardExpiration);
            int eb = ParseCardExpiration(b.cardExpiration);
            return (ea < eb) ? -1 : ((ea > eb) ? 1 : 0);
        }
        if (col == 4)
            return (a.modifiedAt < b.modifiedAt) ? -1 : ((a.modifiedAt > b.modifiedAt) ? 1 : 0);
        return CompareText(a.category, b.category);
    }
    if (col == 0)
        return CompareText(a.title, b.title);
    if (col == 1)
        return CompareText(a.username, b.username);
    if (col == 2)
        return CompareText(a.url, b.url);
    if (col == 4)
        return (a.modifiedAt < b.modifiedAt) ? -1 : ((a.modifiedAt > b.modifiedAt) ? 1 : 0);
    return CompareText(a.category, b.category);
}

// Sorts the rows currently in the list view by `col` in the requested
// direction. The row order is rebuilt from the lParam values, so the vault's
// own entry order is never modified.
static void SortListRows(int col, bool ascending)
{
    if (!g_hListCtrl || col < 0) return;
    int count = ListView_GetItemCount(g_hListCtrl);
    if (count <= 1) return;

    struct SortRow
    {
        LPARAM param;
        std::wstring folderPath; // only used for folder rows
    };
    std::vector<SortRow> rows;
    rows.reserve((size_t)count);
    for (int i = 0; i < count; ++i)
    {
        LVITEMW lvi = {};
        lvi.mask = LVIF_PARAM;
        lvi.iItem = i;
        if (!ListView_GetItem(g_hListCtrl, &lvi))
            continue;
        SortRow row = { lvi.lParam, L"" };
        if (lvi.lParam == kFolderRowParam)
        {
            wchar_t path[1024] = {};
            ListView_GetItemText(g_hListCtrl, i, 2, path, 1024);
            row.folderPath = path;
        }
        rows.push_back(std::move(row));
    }

    std::stable_sort(rows.begin(), rows.end(), [col, ascending](const SortRow& a, const SortRow& b)
    {
        int r = CompareListRows(col, a.param, a.folderPath, b.param, b.folderPath);
        return ascending ? (r < 0) : (r > 0);
    });

    ListView_DeleteAllItems(g_hListCtrl);
    int row = 0;
    for (const auto& r : rows)
    {
        if (r.param == kFolderRowParam)
        {
            size_t slash = r.folderPath.find_last_of(L'\\');
            std::wstring name = (slash == std::wstring::npos) ? r.folderPath
                                                              : r.folderPath.substr(slash + 1);
            InsertFolderRow(row, name, r.folderPath);
        }
        else
        {
            InsertEntryRow(row, (size_t)r.param, g_activeTab);
        }
        ++row;
    }
}

// Shows the sort arrow on the active sort column of the list header.
static void UpdateSortIndicator()
{
    if (!g_hListCtrl) return;
    HWND header = ListView_GetHeader(g_hListCtrl);
    if (!header) return;
    int count = Header_GetItemCount(header);
    for (int i = 0; i < count; ++i)
    {
        HDITEMW item = {};
        item.mask = HDI_FORMAT;
        if (!Header_GetItem(header, i, &item))
            continue;
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == g_sortColumn)
            item.fmt |= g_sortAscending ? HDF_SORTUP : HDF_SORTDOWN;
        Header_SetItem(header, i, &item);
    }
}

// Applies the current sort to the rows already in the list view.
static void SortCurrentList()
{
    if (g_sortColumn >= 0)
        SortListRows(g_sortColumn, g_sortAscending);
    UpdateSortIndicator();
}

// Handles a click on a column header: the first click sorts ascending, the
// next click on the same column sorts descending, and so on.
static void SortListByColumn(int col)
{
    if (!g_hListCtrl || col < 0) return;
    if (col == g_sortColumn)
        g_sortAscending = !g_sortAscending;
    else
    {
        g_sortColumn = col;
        g_sortAscending = true;
    }
    SortCurrentList();
}

static std::wstring ParentFolder(const std::wstring& folder)
{
    size_t pos = folder.find_last_of(L'\\');
    if (pos == std::wstring::npos) return L"";
    return folder.substr(0, pos);
}

static bool FolderExists(const std::wstring& folder)
{
    if (folder.empty()) return true;
    for (const auto& e : g_vault.entries)
    {
        if (e.type != 2) continue;
        if (e.category == folder) return true;
        if (e.category.size() > folder.size() &&
            e.category.compare(0, folder.size(), folder) == 0 &&
            e.category[folder.size()] == L'\\')
            return true;
    }
    return false;
}

// Collects the immediate sub-folder names of `folder` ("" = root) from the
// category paths of file entries.
static void CollectSubfolders(const std::wstring& folder, std::vector<std::wstring>& out)
{
    for (const auto& e : g_vault.entries)
    {
        if (e.type != 2 || e.category.empty()) continue;
        std::wstring rest;
        if (folder.empty())
            rest = e.category;
        else if (e.category.size() > folder.size() &&
                 e.category.compare(0, folder.size(), folder) == 0 &&
                 e.category[folder.size()] == L'\\')
            rest = e.category.substr(folder.size() + 1);
        else
            continue;
        size_t pos = rest.find(L'\\');
        std::wstring name = (pos == std::wstring::npos) ? rest : rest.substr(0, pos);
        if (name.empty()) continue;
        if (std::find(out.begin(), out.end(), name) == out.end())
            out.push_back(name);
    }
    std::sort(out.begin(), out.end(), [](const std::wstring& a, const std::wstring& b)
    {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
}

static std::wstring ToLowerWide(const std::wstring& s)
{
    std::wstring lower = s;
    for (auto& c : lower) c = towlower(c);
    return lower;
}

static void WipeWideString(std::wstring& s);

static bool EntryMatchesSearch(const VaultEntry& e, const std::wstring& lowerSearch)
{
    auto contains = [&](const std::wstring& haystack)
    {
        if (haystack.empty()) return false;
        std::wstring lower = ToLowerWide(haystack);
        bool hit = lower.find(lowerSearch) != std::wstring::npos;
        WipeWideString(lower);
        return hit;
    };
    if (contains(e.title) || contains(e.username) || contains(e.note) ||
        contains(e.category) || contains(e.url) || contains(e.fileName) ||
        contains(e.cardholderName))
        return true;
    // Allow matching only the masked last-4 digits of a credit card, never
    // full card numbers or expiration dates (prevents digit-by-digit probing).
    if (e.type == 3 && !e.cardNumber.empty())
    {
        std::wstring masked = MaskCardNumber(e.cardNumber);
        bool hit = masked.find(lowerSearch) != std::wstring::npos;
        WipeWideString(masked);
        return hit;
    }
    return false;
}

void RefreshList()
{
    if (!g_hListCtrl) return;
    ListView_DeleteAllItems(g_hListCtrl);
    int row = 0;
    if (!g_searchQuery.empty())
    {
        std::wstring lowerSearch = ToLowerWide(g_searchQuery);
        for (size_t i = 0; i < g_vault.entries.size(); ++i)
        {
            const auto& e = g_vault.entries[i];
            if (!EntryVisibleOnActiveTab(e))
                continue;
            if (!EntryMatchesSearch(e, lowerSearch))
                continue;
            InsertEntryRow(row, i, g_activeTab);
            ++row;
        }
        SortCurrentList();
        if (g_activeTab == 0)
            UpdateFolderBar();
        UpdateTabButtons();
        return;
    }
    if (g_activeTab == 0)
    {
        if (!g_currentFolder.empty() && !FolderExists(g_currentFolder))
            g_currentFolder.clear();
        std::vector<std::wstring> subfolders;
        CollectSubfolders(g_currentFolder, subfolders);
        for (const auto& name : subfolders)
        {
            std::wstring full = g_currentFolder.empty() ? name : (g_currentFolder + L"\\" + name);
            InsertFolderRow(row, name, full);
            ++row;
        }
        for (size_t i = 0; i < g_vault.entries.size(); ++i)
        {
            const auto& e = g_vault.entries[i];
            if (e.type != 2) continue;
            if (e.category != g_currentFolder) continue;
            InsertEntryRow(row, i, g_activeTab);
            ++row;
        }
        SortCurrentList();
        UpdateFolderBar();
        UpdateTabButtons();
        return;
    }
    std::wstring filterFolder;
    auto& cats = ActiveCategories();
    if (g_folderFilterIndex > 0 && g_folderFilterIndex <= (int)cats.size())
        filterFolder = cats[g_folderFilterIndex - 1];
    for (size_t i = 0; i < g_vault.entries.size(); ++i)
    {
        const auto& e = g_vault.entries[i];
        if (!EntryVisibleOnActiveTab(e))
            continue;
        if (!filterFolder.empty() && e.category != filterFolder)
            continue;
        InsertEntryRow(row, i, g_activeTab);
        ++row;
    }
    SortCurrentList();
    UpdateTabButtons();
}

void NavigateToFolder(const std::wstring& folder)
{
    g_searchQuery.clear();
    g_currentFolder = folder;
    RefreshList();
    UpdateStatus();
}

void GoUpFolder()
{
    if (g_currentFolder.empty()) return;
    NavigateToFolder(ParentFolder(g_currentFolder));
}

void UpdateFolderBar()
{
    if (g_hFolderPath)
    {
        std::wstring text = L"Root";
        if (!g_currentFolder.empty())
        {
            std::wstring pretty;
            for (wchar_t ch : g_currentFolder)
            {
                if (ch == L'\\') pretty += L" \\ ";
                else pretty += ch;
            }
            text = L"Root \\ " + pretty;
        }
        SetWindowTextW(g_hFolderPath, text.c_str());
    }
    if (g_hUpButton)
        EnableWindow(g_hUpButton, !g_currentFolder.empty());
}

// Returns the vault index of the selected row, or -1.
int GetSelectedEntry()
{
    if (!g_hListCtrl) return -1;
    int row = ListView_GetNextItem(g_hListCtrl, -1, LVNI_SELECTED);
    if (row < 0) return -1;
    LVITEMW lvi = {};
    lvi.mask = LVIF_PARAM;
    lvi.iItem = row;
    if (!ListView_GetItem(g_hListCtrl, &lvi)) return -1;
    if (lvi.lParam == kFolderRowParam) return -1;
    return (int)lvi.lParam;
}

// Collects all selected vault entry indices (excluding folder rows),
// deduplicated and sorted in ascending order.
static void GetSelectedEntryIndices(std::vector<int>& outIndices)
{
    outIndices.clear();
    if (!g_hListCtrl) return;
    int row = -1;
    std::unordered_set<int> seen;
    while ((row = ListView_GetNextItem(g_hListCtrl, row, LVNI_SELECTED)) >= 0)
    {
        LVITEMW lvi = {};
        lvi.mask = LVIF_PARAM;
        lvi.iItem = row;
        if (!ListView_GetItem(g_hListCtrl, &lvi)) continue;
        if (lvi.lParam == kFolderRowParam) continue;
        int idx = (int)lvi.lParam;
        if (idx >= 0 && idx < (int)g_vault.entries.size() && seen.insert(idx).second)
            outIndices.push_back(idx);
    }
    std::sort(outIndices.begin(), outIndices.end());
}

// Collects all selected rows on the Files tab: folder paths and file entry indices.
static void GetSelectedFileRows(std::vector<std::wstring>& outFolders,
                                std::vector<int>& outEntryIndices)
{
    outFolders.clear();
    outEntryIndices.clear();
    if (!g_hListCtrl) return;
    int row = -1;
    std::unordered_set<std::wstring> seenFolders;
    std::unordered_set<int> seenEntries;
    while ((row = ListView_GetNextItem(g_hListCtrl, row, LVNI_SELECTED)) >= 0)
    {
        LVITEMW lvi = {};
        lvi.mask = LVIF_PARAM;
        lvi.iItem = row;
        if (!ListView_GetItem(g_hListCtrl, &lvi)) continue;
        if (lvi.lParam == kFolderRowParam)
        {
            wchar_t path[1024] = {};
            ListView_GetItemText(g_hListCtrl, row, 2, path, 1024);
            if (path[0] && seenFolders.insert(path).second)
                outFolders.emplace_back(path);
        }
        else
        {
            int idx = (int)lvi.lParam;
            if (idx >= 0 && idx < (int)g_vault.entries.size() && seenEntries.insert(idx).second)
                outEntryIndices.push_back(idx);
        }
    }
    std::sort(outEntryIndices.begin(), outEntryIndices.end());
}

static void SelectAllEntries()
{
    if (!g_vaultOpen || !g_hListCtrl)
        return;
    int count = ListView_GetItemCount(g_hListCtrl);
    if (count <= 0)
        return;
    ListView_SetItemState(g_hListCtrl, -1, LVIS_SELECTED, LVIS_SELECTED);
    if (ListView_GetNextItem(g_hListCtrl, -1, LVNI_FOCUSED) < 0)
        ListView_SetItemState(g_hListCtrl, 0, LVIS_FOCUSED, LVIS_FOCUSED);
    SetFocus(g_hListCtrl);
}

// Lets Ctrl+Up/Down move focus and add the target row to the selection while
// keeping existing selections intact (standard ListView only moves focus).
static LRESULT CALLBACK ListCtrlSubclassProc(HWND hwnd, UINT msg, WPARAM wParam,
                                             LPARAM lParam, UINT_PTR uIdSubclass,
                                             DWORD_PTR dwRefData)
{
    (void)dwRefData;
    if (msg == WM_NCDESTROY)
    {
        RemoveWindowSubclass(hwnd, ListCtrlSubclassProc, uIdSubclass);
        return DefSubclassProc(hwnd, msg, wParam, lParam);
    }
    if (msg == WM_KEYDOWN && (wParam == VK_UP || wParam == VK_DOWN))
    {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        if (ctrl && !shift)
        {
            int count = ListView_GetItemCount(hwnd);
            if (count <= 0)
                return 0;
            int focus = ListView_GetNextItem(hwnd, -1, LVNI_FOCUSED);
            if (focus < 0)
                focus = ListView_GetNextItem(hwnd, -1, LVNI_SELECTED);
            int target;
            if (focus < 0)
                target = (wParam == VK_DOWN) ? 0 : (count - 1);
            else if (wParam == VK_DOWN)
                target = (std::min)(count - 1, focus + 1);
            else
                target = (std::max)(0, focus - 1);

            if (focus >= 0 && focus != target)
                ListView_SetItemState(hwnd, focus, 0, LVIS_FOCUSED);
            ListView_SetItemState(hwnd, target, LVIS_SELECTED | LVIS_FOCUSED,
                                  LVIS_SELECTED | LVIS_FOCUSED);
            ListView_SetSelectionMark(hwnd, target);
            ListView_EnsureVisible(hwnd, target, FALSE);
            return 0;
        }
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

//
//  DIALOG HELPER
//

static HWND CreateControl(HWND parent, const wchar_t* cls, const wchar_t* text,
                          DWORD style, int x, int y, int w, int h, HMENU id)
{
    bool isEdit = cls && (_wcsicmp(cls, L"EDIT") == 0);
    HWND control = CreateWindowExW(0, cls, isEdit ? L"" : text, style, x, y, w, h, parent, id,
                                   GetModuleHandleW(NULL), NULL);
    if (control && g_uiFont)
        SendMessageW(control, WM_SETFONT, (WPARAM)g_uiFont, MAKELPARAM(TRUE, 0));
    if (control && isEdit && text && text[0])
        SetWindowTextW(control, text);
    return control;
}

//
//  PASSWORD STRENGTH STATUS BAR
//

static const wchar_t* kStrengthMeterClass = L"MCSNStrengthMeter";
static const wchar_t* kStrengthMeterProp = L"MCSNStrengthMeterState";

struct StrengthMeterState
{
    int score = 0;
    std::wstring text;
    HFONT font = nullptr;
};

static COLORREF StrengthColorForScore(int score)
{
    if (score < 0) score = 0;
    if (score > 100) score = 100;

    struct Stop { int score; int r; int g; int b; };
    static const Stop stops[] = {
        { 0,   220,  30,  30 }, // red
        { 25,  235, 120,  20 }, // orange
        { 50,  220, 200,  20 }, // yellow
        { 75,   90, 180,  60 }, // light green
        { 100,   0, 100,   0 }, // dark green
    };

    const int count = (int)(sizeof(stops) / sizeof(stops[0]));
    for (int i = 1; i < count; ++i)
    {
        if (score <= stops[i].score)
        {
            const Stop& a = stops[i - 1];
            const Stop& b = stops[i];
            double t = (double)(score - a.score) / (double)(b.score - a.score);
            int r = (int)(a.r + (b.r - a.r) * t + 0.5);
            int g = (int)(a.g + (b.g - a.g) * t + 0.5);
            int bl = (int)(a.b + (b.b - a.b) * t + 0.5);
            return RGB(r, g, bl);
        }
    }
    return RGB(stops[count - 1].r, stops[count - 1].g, stops[count - 1].b);
}

static COLORREF StrengthTextColorForScore(int score)
{
    // The centered label sits over the light gray track until the fill reaches
    // the middle of the bar. Once the fill is dark green, switch to white so
    // the text stays readable.
    if (score < 50)
        return RGB(20, 20, 20);

    COLORREF fill = StrengthColorForScore(score);
    double luminance = (0.299 * GetRValue(fill) + 0.587 * GetGValue(fill) +
                        0.114 * GetBValue(fill)) / 255.0;
    return luminance < 0.40 ? RGB(255, 255, 255) : RGB(20, 20, 20);
}

static LRESULT CALLBACK StrengthMeterWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    StrengthMeterState* state = (StrengthMeterState*)GetPropW(hwnd, kStrengthMeterProp);

    switch (msg)
    {
    case WM_NCCREATE:
    {
        StrengthMeterState* created = new StrengthMeterState();
        SetPropW(hwnd, kStrengthMeterProp, (HANDLE)created);
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    case WM_SETFONT:
        if (state)
            state->font = (HFONT)wParam;
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    case WM_GETFONT:
        return state ? (LRESULT)state->font : 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);

        int score = state ? state->score : 0;
        if (score < 0) score = 0;
        if (score > 100) score = 100;

        HBRUSH frameBrush = CreateSolidBrush(RGB(120, 120, 120));
        FillRect(hdc, &rc, frameBrush);
        DeleteObject(frameBrush);

        RECT inner = rc;
        InflateRect(&inner, -1, -1);
        if (inner.right > inner.left && inner.bottom > inner.top)
        {
            HBRUSH backBrush = CreateSolidBrush(RGB(235, 235, 235));
            FillRect(hdc, &inner, backBrush);
            DeleteObject(backBrush);

            int fillWidth = (inner.right - inner.left) * score / 100;
            if (fillWidth > 0)
            {
                RECT fill = inner;
                fill.right = inner.left + fillWidth;
                COLORREF color = StrengthColorForScore(score);
                HBRUSH fillBrush = CreateSolidBrush(color);
                FillRect(hdc, &fill, fillBrush);
                DeleteObject(fillBrush);
            }
        }

        if (state && !state->text.empty())
        {
            HFONT oldFont = nullptr;
            if (state->font)
                oldFont = (HFONT)SelectObject(hdc, state->font);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, StrengthTextColorForScore(score));
            RECT textRect = rc;
            DrawTextW(hdc, state->text.c_str(), -1, &textRect,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (oldFont)
                SelectObject(hdc, oldFont);
        }

        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_NCDESTROY:
    {
        StrengthMeterState* stored = (StrengthMeterState*)RemovePropW(hwnd, kStrengthMeterProp);
        delete stored;
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void EnsureStrengthMeterClass()
{
    static bool registered = false;
    if (registered) return;

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = StrengthMeterWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kStrengthMeterClass;
    RegisterClassExW(&wc);
    registered = true;
}

static HWND CreateStrengthMeter(HWND parent, int x, int y, int w, int h, int id)
{
    EnsureStrengthMeterClass();
    HWND meter = CreateWindowExW(0, kStrengthMeterClass, L"",
        WS_CHILD | WS_VISIBLE, x, y, w, h, parent, (HMENU)(INT_PTR)id,
        GetModuleHandleW(NULL), NULL);
    if (meter && g_uiFont)
        SendMessageW(meter, WM_SETFONT, (WPARAM)g_uiFont, MAKELPARAM(TRUE, 0));
    return meter;
}

static void SetStrengthMeter(HWND meter, int score, const std::wstring& text)
{
    if (!meter) return;
    StrengthMeterState* state = (StrengthMeterState*)GetPropW(meter, kStrengthMeterProp);
    if (!state) return;
    if (score < 0) score = 0;
    if (score > 100) score = 100;
    state->score = score;
    state->text = text;
    InvalidateRect(meter, nullptr, TRUE);
    UpdateWindow(meter);
}

static LRESULT StrengthMeterGetText(HWND hwnd, WPARAM wParam, LPARAM lParam)
{
    StrengthMeterState* state = (StrengthMeterState*)GetPropW(hwnd, kStrengthMeterProp);
    const std::wstring& text = state ? state->text : std::wstring();
    if (lParam && wParam > 0)
    {
        size_t count = text.size();
        if (count > (size_t)wParam - 1)
            count = (size_t)wParam - 1;
        if (count > 0)
            memcpy((void*)lParam, text.data(), count * sizeof(wchar_t));
        ((wchar_t*)lParam)[count] = L'\0';
        return (LRESULT)count;
    }
    return (LRESULT)text.size();
}

static LRESULT StrengthMeterSetText(HWND hwnd, LPARAM lParam)
{
    StrengthMeterState* state = (StrengthMeterState*)GetPropW(hwnd, kStrengthMeterProp);
    if (!state) return 0;
    state->text = lParam ? (const wchar_t*)lParam : L"";
    InvalidateRect(hwnd, NULL, TRUE);
    return 1;
}

static LRESULT CALLBACK StrengthMeterSubclassProc(HWND hwnd, UINT msg, WPARAM wParam,
                                                  LPARAM lParam, UINT_PTR, DWORD_PTR)
{
    if (msg == WM_GETTEXT)
        return StrengthMeterGetText(hwnd, wParam, lParam);
    if (msg == WM_GETTEXTLENGTH)
    {
        StrengthMeterState* state = (StrengthMeterState*)GetPropW(hwnd, kStrengthMeterProp);
        return state ? (LRESULT)state->text.size() : 0;
    }
    if (msg == WM_SETTEXT)
        return StrengthMeterSetText(hwnd, lParam);
    if (msg == WM_NCDESTROY)
        RemoveWindowSubclass(hwnd, StrengthMeterSubclassProc, 1);
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

static HWND CreateStrengthStatusBar(HWND parent, int x, int y, int w, int h, int id)
{
    HWND meter = CreateStrengthMeter(parent, x, y, w, h, id);
    if (meter)
        SetWindowSubclass(meter, StrengthMeterSubclassProc, 1, 0);
    return meter;
}

static const wchar_t* kNoCategoryLabel = L"No Category";

// Creates a read-only category drop-down populated from the categories managed
// for the entry's tab. Index 0 is the uncategorized placeholder, which maps to
// an empty category string on save.
static HWND CreateCategoryCombo(HWND parent, const std::vector<std::wstring>& categories,
                                const std::wstring& selected, int x, int y, int w, int h)
{
    HWND combo = CreateControl(parent, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP | CBS_DROPDOWNLIST,
        x, y, w, h, (HMENU)IDC_ENTRY_CATEGORY);
    if (!combo) return nullptr;

    SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)kNoCategoryLabel);
    int selectedIndex = 0;
    bool found = selected.empty();
    for (const auto& cat : categories)
    {
        if (cat.empty()) continue;
        int idx = (int)SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)cat.c_str());
        if (!found && cat == selected)
        {
            selectedIndex = idx;
            found = true;
        }
    }
    // Keep a legacy category visible even if it is missing from the managed
    // list, so editing another field does not silently clear it.
    if (!found)
    {
        int idx = (int)SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)selected.c_str());
        if (idx != CB_ERR) selectedIndex = idx;
    }
    SendMessageW(combo, CB_SETCURSEL, selectedIndex, 0);
    return combo;
}

static std::wstring GetSelectedCategory(HWND combo)
{
    if (!combo) return L"";
    int sel = (int)SendMessageW(combo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR || sel == 0) return L"";
    int len = (int)SendMessageW(combo, CB_GETLBTEXTLEN, (WPARAM)sel, 0);
    if (len <= 0) return L"";
    std::wstring text((size_t)len + 1, L'\0');
    int copied = (int)SendMessageW(combo, CB_GETLBTEXT, (WPARAM)sel, (LPARAM)&text[0]);
    text.resize(copied > 0 ? (size_t)copied : 0);
    return text;
}

//
//  MODAL DIALOG INFRASTRUCTURE
//
//  These dialogs are plain windows, so button clicks arrive as WM_COMMAND
//  messages *sent* (not posted) to the dialog's window procedure. A hand
//  written GetMessageW loop therefore never sees them, which is why the
//  OK/Cancel buttons appeared to do nothing.
//
//  The dialog class below forwards WM_COMMAND, WM_TIMER and WM_CLOSE to a
//  std::function handler stored in the window's user data, so the modal loop
//  in RunModalDialog() can drive the dialog and pick up its result.
//

typedef std::function<void(HWND, UINT, WPARAM, LPARAM)> DialogHandler;

static const wchar_t* kDialogProp = L"MCSNDialogHandler";
// Set only on dialogs whose handler paints the client area itself (image viewer).
static const wchar_t* kDialogPaintProp = L"MCSNDialogPaint";

static LRESULT CALLBACK DialogWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_COMMAND:
    case WM_TIMER:
    case WM_CLOSE:
    case WM_NOTIFY:
    {
        DialogHandler* handler = (DialogHandler*)GetPropW(hwnd, kDialogProp);
        if (handler && *handler)
        {
            (*handler)(hwnd, msg, wParam, lParam);
            return 0;
        }
        if (msg == WM_CLOSE)
        {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    }
    case WM_PAINT:
    {
        // Only forward painting when the dialog opted in; otherwise the
        // default background erase must run or the dialog renders blank.
        if (GetPropW(hwnd, kDialogPaintProp))
        {
            DialogHandler* handler = (DialogHandler*)GetPropW(hwnd, kDialogProp);
            if (handler && *handler)
            {
                (*handler)(hwnd, msg, wParam, lParam);
                return 0;
            }
        }
        break;
    }
    case WM_DESTROY:
        RemovePropW(hwnd, kDialogProp);
        RemovePropW(hwnd, kDialogPaintProp);
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void EnsureDialogClass()
{
    static bool s_registered = false;
    if (!s_registered)
    {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.style = CS_OWNDC;
        wc.lpfnWndProc = DialogWndProc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"MCSNDialog";
        RegisterClassExW(&wc);
        s_registered = true;
    }
}

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static void ApplyCaptureProtection(HWND hwnd)
{
    if (!hwnd || !IsWindow(hwnd))
        return;
    if (!SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE))
        SetWindowDisplayAffinity(hwnd, WDA_MONITOR);
}

// Creates a dialog window, disables the owner (making it truly modal) and runs
// the message pump until the handler destroys the dialog.
static HWND CreateModalDialog(HWND owner, const wchar_t* title, int w, int h,
                              DialogHandler handler)
{
    EnsureDialogClass();

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"MCSNDialog", title,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, w, h, owner, NULL, GetModuleHandleW(NULL), NULL);
    if (!dlg)
        return nullptr;

    ApplyCaptureProtection(dlg);

    // The handler object must outlive the message loop.
    if (handler)
        SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(std::move(handler)));

    RECT rcOwner, rcDlg;
    GetWindowRect(owner, &rcOwner);
    GetWindowRect(dlg, &rcDlg);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - (rcDlg.right - rcDlg.left)) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - (rcDlg.bottom - rcDlg.top)) / 2;
    SetWindowPos(dlg, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);

    if (owner)
        EnableWindow(owner, FALSE);

    return dlg;
}

static void RunModalDialog(HWND dlg, HWND owner)
{
    g_openModalDialogs.push_back(dlg);
    MSG msg;
    while (IsWindow(dlg))
    {
        // The pump must stay thread-wide: child controls receive their own
        // posted messages (WM_PAINT, WM_MOUSEMOVE, BM_CLICK...), so scoping it
        // to the dialog would freeze them. Modality comes from disabling the
        // owner, which blocks menus and accelerators.
        if (GetMessageW(&msg, NULL, 0, 0) <= 0)
            break; // WM_QUIT or error
        if (!IsDialogMessageW(dlg, &msg))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    auto it = std::find(g_openModalDialogs.begin(), g_openModalDialogs.end(), dlg);
    if (it != g_openModalDialogs.end())
        g_openModalDialogs.erase(it);

    if (owner)
    {
        EnableWindow(owner, TRUE);
        SetActiveWindow(owner);
    }

    // Free the handler if the dialog was destroyed without WM_DESTROY cleanup.
    DialogHandler* handler = (DialogHandler*)RemovePropW(dlg, kDialogProp);
    delete handler;

    if (IsWindow(dlg))
        DestroyWindow(dlg);
}

//
//  PROGRESS DIALOG
//
//  Long running uploads and decryptions report progress through a modal
//  window with a progress bar. The work runs on the UI thread, so the dialog
//  pumps its own messages between steps to stay responsive.
//

struct ProgressDialog
{
    HWND dlg = nullptr;
    HWND bar = nullptr;
    HWND label = nullptr;
    HWND owner = nullptr;
    uint64_t total = 0;
    uint64_t done = 0;
    int lastPercent = -1;
    ULONGLONG lastPump = 0;
};

static void PumpProgressMessages()
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
    {
        if (msg.message == WM_QUIT)
        {
            PostQuitMessage((int)msg.wParam);
            break;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void UpdateProgressDialog(ProgressDialog& pd, uint64_t done, uint64_t total)
{
    if (!pd.dlg) return;
    pd.done = done;
    if (total > 0) pd.total = total;

    int percent = 0;
    if (pd.total > 0)
    {
        uint64_t clamped = done > pd.total ? pd.total : done;
        percent = (int)((clamped * 100) / pd.total);
        if (percent > 100) percent = 100;
    }
    if (percent != pd.lastPercent)
    {
        pd.lastPercent = percent;
        SendMessageW(pd.bar, PBM_SETPOS, (WPARAM)percent, 0);
        std::wstring line = std::to_wstring(percent) + L"%";
        SetWindowTextW(pd.label, line.c_str());
    }

    // Repaint at most ~20 times a second so the bar stays smooth without
    // spending all the time in the message pump.
    ULONGLONG now = GetTickCount64();
    if (now - pd.lastPump >= 50)
    {
        pd.lastPump = now;
        PumpProgressMessages();
    }
}

static void CloseProgressDialog(ProgressDialog& pd)
{
    if (pd.dlg)
    {
        DestroyWindow(pd.dlg);
        pd.dlg = nullptr;
    }
    if (pd.owner)
    {
        EnableWindow(pd.owner, TRUE);
        SetActiveWindow(pd.owner);
        pd.owner = nullptr;
    }
}

static bool OpenProgressDialog(ProgressDialog& pd, HWND owner, const wchar_t* title)
{
    pd = ProgressDialog();
    pd.dlg = CreateModalDialog(owner, title, 460, 150, nullptr);
    if (!pd.dlg) return false;
    pd.owner = owner;

    pd.label = CreateControl(pd.dlg, L"STATIC", L"0%",
        WS_CHILD | WS_VISIBLE | SS_CENTER, 15, 15, 420, 20, NULL);
    pd.bar = CreateControl(pd.dlg, PROGRESS_CLASSW, L"",
        WS_CHILD | WS_VISIBLE, 15, 45, 420, 24, NULL);
    SendMessageW(pd.bar, PBM_SETRANGE32, 0, 100);
    SendMessageW(pd.bar, PBM_SETPOS, 0, 0);

    UpdateWindow(pd.dlg);
    PumpProgressMessages();
    return true;
}

// Every save re-encrypts the payload and re-copies all attachments, so a vault
// holding large files makes even a one-field edit slow. Show the progress
// dialog once the rewrite is big enough to be noticeable.
static bool SaveVaultWithProgress(HWND owner, const wchar_t* title)
{
    ProgressDialog pd;
    bool showProgress = GetVaultSaveWork(g_vault) >= 1024ull * 1024;
    if (showProgress)
        OpenProgressDialog(pd, owner, title);

    struct SaveCtx { ProgressDialog* pd; } ctx = { &pd };
    VaultProgressFn progress = [](void* p, uint64_t done, uint64_t total)
    {
        auto* c = (SaveCtx*)p;
        if (!c->pd) return;
        UpdateProgressDialog(*c->pd, done, total);
    };

    bool saved = SaveVault(g_vaultPath, g_vault,
                           showProgress ? progress : nullptr, &ctx);
    CloseProgressDialog(pd);
    return saved;
}

// Reads the full text of a control without truncating it.
static std::wstring GetControlText(HWND control)
{
    if (!control) return L"";
    int len = GetWindowTextLengthW(control);
    if (len <= 0) return L"";
    std::wstring text((size_t)len + 1, L'\0');
    int copied = GetWindowTextW(control, &text[0], len + 1);
    text.resize(copied > 0 ? (size_t)copied : 0);
    return text;
}

static bool IsChecked(HWND control)
{
    return control && SendMessageW(control, BM_GETCHECK, 0, 0) == BST_CHECKED;
}

// Scrubs a string's buffer on scope exit so secrets do not linger on the heap.
struct WipeOnExit
{
    std::wstring& s;
    explicit WipeOnExit(std::wstring& str) : s(str) {}
    ~WipeOnExit()
    {
        if (!s.empty()) SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
        s.clear();
        s.shrink_to_fit();
    }
};

// Overwrites an EDIT/RichEdit control's internal buffer before clearing it
// and drops undo history so secrets do not linger in control heap buffers.
static void ScrubAndClearEditControl(HWND ctrl)
{
    if (!ctrl || !IsWindow(ctrl))
        return;
    int len = GetWindowTextLengthW(ctrl);
    if (len > 0)
    {
        LONG style = GetWindowLongW(ctrl, GWL_STYLE);
        bool wasReadOnly = (style & ES_READONLY) != 0;
        if (wasReadOnly)
            SendMessageW(ctrl, EM_SETREADONLY, FALSE, 0);

        std::wstring scrub((size_t)len, L' ');
        SendMessageW(ctrl, EM_SETSEL, 0, -1);
        SendMessageW(ctrl, EM_REPLACESEL, FALSE, (LPARAM)scrub.c_str());
        SecureZeroMemory(&scrub[0], scrub.size() * sizeof(wchar_t));

        if (wasReadOnly)
            SendMessageW(ctrl, EM_SETREADONLY, TRUE, 0);
    }
    SetWindowTextW(ctrl, L"");
    SendMessageW(ctrl, EM_EMPTYUNDOBUFFER, 0, 0);
}

static std::wstring SanitizeVaultFileName(const std::wstring& name)
{
    std::wstring base = name;
    for (auto& c : base)
    {
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|')
            c = L'_';
    }
    return base;
}

static std::wstring BuildVaultFileName(const std::wstring& vaultName)
{
    time_t now = time(nullptr);
    struct tm tmbuf;
    localtime_s(&tmbuf, &now);

    std::wstring base = SanitizeVaultFileName(vaultName);
    wchar_t fileName[MAX_PATH] = {};
    swprintf_s(fileName, MAX_PATH, L"%s_%04d%02d%02d_%02d%02d%02d.mcsnv",
        base.c_str(), tmbuf.tm_year + 1900, tmbuf.tm_mon + 1, tmbuf.tm_mday,
        tmbuf.tm_hour, tmbuf.tm_min, tmbuf.tm_sec);
    return fileName;
}


// Single-line text prompt. Returns false when the user cancels.
static bool PromptForText(HWND owner, const wchar_t* title, const wchar_t* label,
                          const std::wstring& initial, std::wstring& out)
{
    HWND dlg = CreateModalDialog(owner, title, 420, 180, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", label, WS_CHILD | WS_VISIBLE, 15, 15, 380, 20, NULL);
    HWND edText = CreateControl(dlg, L"EDIT", initial.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 15, 40, 380, 26, (HMENU)IDC_PROMPT_TEXT);
    CreateControl(dlg, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 185, 95, 100, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 295, 95, 100, 32, (HMENU)IDCANCEL);

    bool accepted = false;

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        out = GetControlText(edText);
        accepted = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edText);
    SendMessageW(edText, EM_SETSEL, 0, -1);
    RunModalDialog(dlg, owner);
    return accepted;
}

//
//  CREATE VAULT DIALOG
//

bool CreateVaultDialog(HWND hwnd)
{
    HWND dlg = CreateModalDialog(hwnd, L"Create Vault", 560, 380, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", L"Vault Name:", WS_CHILD | WS_VISIBLE, 15, 15, 120, 20, NULL);
    HWND edName = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 140, 15, 400, 24, (HMENU)IDC_VAULT_NAME);

    CreateControl(dlg, L"STATIC", L"Master Password:", WS_CHILD | WS_VISIBLE, 15, 55, 120, 20, NULL);
    HWND edPass = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 140, 55, 400, 24, (HMENU)IDC_VAULT_PASSWORD);

    CreateControl(dlg, L"STATIC", L"Confirm Password:", WS_CHILD | WS_VISIBLE, 15, 95, 120, 20, NULL);
    HWND edConfirm = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 140, 95, 400, 24, (HMENU)IDC_VAULT_PASSWORD_CONFIRM);

    CreateControl(dlg, L"STATIC",
        L"WARNING: If you lose the master password, your vault CANNOT be recovered.\nNo recovery key or backdoor exists.",
        WS_CHILD | WS_VISIBLE, 15, 140, 530, 50, NULL);

    CreateControl(dlg, L"STATIC",
        L"Choose a strong password (minimum 12 characters; avoid repeats, sequences, or common words).",
        WS_CHILD | WS_VISIBLE, 15, 192, 530, 20, NULL);

    CreateControl(dlg, L"STATIC", L"Security Profile:", WS_CHILD | WS_VISIBLE, 15, 222, 120, 20, NULL);
    HWND cmbProfile = CreateControl(dlg, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL, 140, 220, 400, 120, (HMENU)IDC_VAULT_SECURITY_PROFILE);
    SendMessageW(cmbProfile, CB_ADDSTRING, 0, (LPARAM)L"Standard (Argon2id: 64 MiB, 3 passes, 4 lanes)");
    SendMessageW(cmbProfile, CB_ADDSTRING, 0, (LPARAM)L"High (Argon2id: 128 MiB, 4 passes, 4 lanes)");
    SendMessageW(cmbProfile, CB_ADDSTRING, 0, (LPARAM)L"Maximum (Argon2id: 256 MiB, 4 passes, 4 lanes)");
    SendMessageW(cmbProfile, CB_SETCURSEL, 0, 0);

    RECT clientRect = {};
    GetClientRect(dlg, &clientRect);
    const int meterMargin = 15;
    const int meterWidth = (clientRect.right - clientRect.left) - 2 * meterMargin;
    HWND strengthMeter = CreateStrengthStatusBar(dlg, meterMargin, 258, meterWidth, 24, IDC_VAULT_STRENGTH);
    SetStrengthMeter(strengthMeter, 0, L"Strength: 0 / 100");

    CreateControl(dlg, L"BUTTON", L"Create", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 160, 300, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 290, 300, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto updateStrength = [&]()
    {
        std::wstring pass = GetControlText(edPass);
        WipeOnExit wipePass(pass);
        int score = PasswordGenerator::EstimateStrength(pass);
        wchar_t strBuf[64] = {};
        swprintf_s(strBuf, L"Strength: %d / 100", score);
        SetStrengthMeter(strengthMeter, score, strBuf);
    };

    auto clearPasswords = [&]()
    {
        ScrubAndClearEditControl(edPass);
        ScrubAndClearEditControl(edConfirm);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_VAULT_PASSWORD && code == EN_CHANGE)
        {
            updateStrength();
            return;
        }
        if (id == IDCANCEL)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        std::wstring name = GetControlText(edName);
        std::wstring pass = GetControlText(edPass);
        std::wstring confirm = GetControlText(edConfirm);
        WipeOnExit wipePass(pass);
        WipeOnExit wipeConfirm(confirm);

        if (name.empty()) { MessageBoxW(d, L"Please enter a vault name.", L"Create Vault", MB_OK | MB_ICONWARNING); SetFocus(edName); return; }
        if (pass.empty()) { MessageBoxW(d, L"Please enter a master password.", L"Create Vault", MB_OK | MB_ICONWARNING); SetFocus(edPass); return; }
        if (pass != confirm) { MessageBoxW(d, L"Passwords do not match.", L"Create Vault", MB_OK | MB_ICONWARNING); SetFocus(edConfirm); return; }
        if (pass.size() < Vault::kMinMasterPasswordLength) { MessageBoxW(d, L"Master password must be at least 12 characters.", L"Create Vault", MB_OK | MB_ICONWARNING); SetFocus(edPass); return; }
        if (IsWeakMasterPassword(pass)) { MessageBoxW(d, L"Master password is too weak. Avoid repeated characters, simple sequences, or common words.", L"Create Vault", MB_OK | MB_ICONWARNING); SetFocus(edPass); return; }

        int profileIdx = (int)SendMessageW(cmbProfile, CB_GETCURSEL, 0, 0);
        uint32_t tCost = Vault::kMinArgon2TimeCost;
        uint32_t mCost = Vault::kMinArgon2MemoryCost;
        uint32_t lanes = 4;
        if (profileIdx == 1) { tCost = 4; mCost = 131072; }
        else if (profileIdx == 2) { tCost = 4; mCost = 262144; }

        std::wstring suggested = BuildVaultFileName(name);
        wchar_t filePath[MAX_PATH] = {};
        wcsncpy_s(filePath, suggested.c_str(), _TRUNCATE);
        OPENFILENAMEW ofn = {};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = d;
        ofn.lpstrFilter = L"Vault Files (*.mcsnv)\0*.mcsnv\0All Files (*.*)\0*.*\0";
        ofn.lpstrFile = filePath;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        ofn.lpstrDefExt = L"mcsnv";

        if (!GetSaveFileNameW(&ofn))
            return;

        HCURSOR oldCursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        Vault created;
        bool ok = CreateVault(filePath, name, pass, &created, tCost, mCost, lanes);
        SetCursor(oldCursor);

        if (!ok)
        {
            MessageBoxW(d, L"Failed to create the vault.\n\nThe master password must be at least 12 characters, and the path must be valid and writable.",
                        L"Create Vault", MB_OK | MB_ICONERROR);
            return;
        }

        g_vault = std::move(created);
        ProtectVaultKey(g_vault);
        g_vaultPath = filePath;
        g_vaultOpen = true;
        ++g_vaultLockGeneration;
        g_folderFilterIndex = 0;
        g_sortColumn = -1;
        g_sortAscending = true;
        g_currentFolder.clear();
        ClearFileClipboard();
        clearPasswords();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edName);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  OPEN VAULT DIALOG
//

// Persists across dialog close/reopen so dismissing the dialog cannot reset the delay.
static uint32_t g_failedUnlockAttempts = 0;

bool OpenVaultDialog(HWND hwnd)
{
    HWND dlg = CreateModalDialog(hwnd, L"Open Vault", 560, 300, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", L"Vault File:", WS_CHILD | WS_VISIBLE, 15, 15, 100, 20, NULL);
    HWND edPath = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 120, 15, 340, 24, (HMENU)IDC_OPEN_PATH);
    CreateControl(dlg, L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 470, 15, 80, 24, (HMENU)IDC_OPEN_BROWSE);

    CreateControl(dlg, L"STATIC", L"Master Password:", WS_CHILD | WS_VISIBLE, 15, 55, 120, 20, NULL);
    HWND edPass = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 140, 55, 400, 24, (HMENU)IDC_OPEN_PASSWORD);

    CreateControl(dlg, L"STATIC",
        L"Enter the master password to unlock the vault.",
        WS_CHILD | WS_VISIBLE, 15, 100, 530, 20, NULL);

    CreateControl(dlg, L"BUTTON", L"Open", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 160, 210, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 290, 210, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            ScrubAndClearEditControl(edPass);
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            ScrubAndClearEditControl(edPass);
            DestroyWindow(d);
            return;
        }
        if (id == IDC_OPEN_BROWSE)
        {
            wchar_t filePath[MAX_PATH] = {};
            OPENFILENAMEW ofn = {};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = d;
            ofn.lpstrFilter = L"Vault Files (*.mcsnv)\0*.mcsnv\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = filePath;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrDefExt = L"mcsnv";

            if (GetOpenFileNameW(&ofn))
            {
                SetWindowTextW(edPath, filePath);
                SetFocus(edPass);
            }
            return;
        }
        if (id != IDOK)
            return;

        std::wstring path = GetControlText(edPath);
        std::wstring pass = GetControlText(edPass);
        WipeOnExit wipePass(pass);

        if (path.empty()) { MessageBoxW(d, L"Please select a vault file.", L"Open Vault", MB_OK | MB_ICONWARNING); SetFocus(edPath); return; }
        if (pass.empty()) { MessageBoxW(d, L"Please enter the master password.", L"Open Vault", MB_OK | MB_ICONWARNING); SetFocus(edPass); return; }

        HCURSOR oldCursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        Vault opened;

        // Large vaults take a while to read and decrypt, so show progress.
        ProgressDialog pd;
        bool showProgress = false;
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad))
        {
            uint64_t size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
            showProgress = size >= 1024ull * 1024;
        }
        if (showProgress)
            OpenProgressDialog(pd, d, L"Opening Vault");

        struct OpenCtx { ProgressDialog* pd; } octx = { &pd };
        VaultProgressFn openProgress = [](void* ctx, uint64_t done, uint64_t total)
        {
            auto* c = (OpenCtx*)ctx;
            if (!c->pd) return;
            UpdateProgressDialog(*c->pd, done, total);
        };

        bool ok = OpenVault(path, pass, opened,
                            showProgress ? openProgress : nullptr, &octx);
        CloseProgressDialog(pd);

        if (!ok)
        {
            if (g_failedUnlockAttempts < UINT32_MAX)
                g_failedUnlockAttempts++;
            // Bounded escalating delay: 500 ms, 1 s, 2 s, 4 s, 5 s max.
            DWORD delayMs = (g_failedUnlockAttempts >= 5)
                ? 5000u
                : (500u << (g_failedUnlockAttempts - 1));
            Sleep(delayMs);
            SetCursor(oldCursor);

            wchar_t errBuf[192] = {};
            swprintf_s(errBuf,
                L"Failed to open the vault.\n\nIncorrect password or corrupted file.\nFailed attempts: %u",
                g_failedUnlockAttempts);
            MessageBoxW(d, errBuf, L"Open Vault", MB_OK | MB_ICONERROR);
            SetFocus(edPass);
            SendMessageW(edPass, EM_SETSEL, 0, -1);
            return;
        }

        SetCursor(oldCursor);
        g_failedUnlockAttempts = 0;

        g_vault = std::move(opened);
        ProtectVaultKey(g_vault);
        g_vaultPath = path;
        g_vaultOpen = true;
        ++g_vaultLockGeneration;
        g_folderFilterIndex = 0;
        g_sortColumn = -1;
        g_sortAscending = true;
        g_currentFolder.clear();
        ClearFileClipboard();
        ScrubAndClearEditControl(edPass);
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edPath);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  CLICKABLE LINKS IN TEXT CONTROLS
//
//  Plain EDIT controls cannot host hyperlinks, so the URL field and the note
//  body are RichEdit controls with automatic URL detection enabled. Clicking a
//  detected link raises EN_LINK, which opens the URL in the default browser.
//

static const wchar_t* kLinkUrlProp = L"MCSNLinkUrl";
static const wchar_t* kLinkEditProcProp = L"MCSNLinkEditProc";

static bool IsRichEditAvailable()
{
    static int s_available = -1;
    if (s_available < 0)
        s_available = LoadLibraryExW(L"Msftedit.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32) ? 1 : 0;
    return s_available == 1;
}

static std::wstring TrimWhitespace(const std::wstring& s)
{
    size_t start = 0, end = s.size();
    while (start < end && iswspace(s[start])) ++start;
    while (end > start && iswspace(s[end - 1])) --end;
    return s.substr(start, end - start);
}

// Validates and normalizes user-supplied URLs to an explicit safe-scheme
// allowlist (https://, http://, mailto:). Returns empty string on rejection.
static std::wstring NormalizeUrl(const std::wstring& raw)
{
    std::wstring url = TrimWhitespace(raw);
    if (url.empty()) return L"";

    for (wchar_t ch : url)
    {
        if (ch < 0x20 || ch == 0x7F)
            return L"";
    }

    // Reject UNC paths and protocol-relative URLs.
    if (url.size() >= 2 &&
        ((url[0] == L'\\' && url[1] == L'\\') || (url[0] == L'/' && url[1] == L'/')))
        return L"";

    auto isValidAuthority = [](const std::wstring& s, size_t start) -> bool {
        if (start >= s.size()) return false;
        size_t end = s.find_first_of(L"/?#", start);
        if (end == std::wstring::npos) end = s.size();
        if (end == start) return false;
        for (size_t i = start; i < end; ++i)
        {
            if (iswspace(s[i]) || s[i] == L'\\')
                return false;
        }
        return true;
    };

    size_t colonPos = url.find(L':');
    size_t delimPos = url.find_first_of(L"/?#");
    if (colonPos != std::wstring::npos && (delimPos == std::wstring::npos || colonPos < delimPos))
    {
        std::wstring scheme = url.substr(0, colonPos);
        for (wchar_t& ch : scheme)
            ch = (wchar_t)towlower(ch);

        if (scheme == L"mailto")
        {
            std::wstring recipient = TrimWhitespace(url.substr(colonPos + 1));
            if (recipient.empty())
                return L"";
            return L"mailto:" + recipient;
        }
        if (scheme == L"https" || scheme == L"http")
        {
            if (url.compare(colonPos, 3, L"://") != 0)
                return L"";
            if (!isValidAuthority(url, colonPos + 3))
                return L"";
            return scheme + url.substr(colonPos);
        }
        return L"";
    }

    if (url[0] == L'\\' || url[0] == L'/')
        return L"";
    std::wstring normalized = L"https://" + url;
    if (!isValidAuthority(normalized, 8))
        return L"";
    return normalized;
}

static void OpenUrl(HWND owner, const std::wstring& raw)
{
    std::wstring trimmed = TrimWhitespace(raw);
    if (trimmed.empty()) return;
    std::wstring url = NormalizeUrl(trimmed);
    if (url.empty())
    {
        MessageBoxW(owner,
            L"Blocked unsafe or unsupported link.\nOnly https://, http://, and mailto: links can be opened.",
            L"Open Link", MB_OK | MB_ICONWARNING);
        return;
    }
    ShellExecuteW(owner, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

// Opens the URL stored on a link-enabled RichEdit control.
static void OpenLinkEditUrl(HWND edit)
{
    const std::wstring* url = (const std::wstring*)GetPropW(edit, kLinkUrlProp);
    if (url && !url->empty())
        OpenUrl(GetParent(edit), *url);
}

// Subclasses a link-enabled RichEdit so a click anywhere on the control opens
// its URL. Used for the single-line URL field, where the whole value is a link.
static LRESULT CALLBACK LinkEditSubclassProc(HWND hwnd, UINT msg, WPARAM wParam,
                                             LPARAM lParam, UINT_PTR, DWORD_PTR)
{
    if (msg == WM_LBUTTONUP)
    {
        OpenLinkEditUrl(hwnd);
        return 0;
    }
    if (msg == WM_SETCURSOR && LOWORD(lParam) == HTCLIENT)
    {
        SetCursor(LoadCursorW(NULL, IDC_HAND));
        return TRUE;
    }
    if (msg == WM_NCDESTROY)
    {
        RemoveWindowSubclass(hwnd, LinkEditSubclassProc, 1);
        std::wstring* stored = (std::wstring*)RemovePropW(hwnd, kLinkUrlProp);
        delete stored;
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

// Explicitly sets the RichEdit default character format with DEFAULT_CHARSET
// so Greek and other Unicode scripts render reliably from the first glyph.
static void ApplyRichEditFont(HWND edit)
{
    if (!edit || !g_uiFont) return;
    SendMessageW(edit, WM_SETFONT, (WPARAM)g_uiFont, MAKELPARAM(FALSE, 0));

    LOGFONTW lf = {};
    if (GetObjectW(g_uiFont, sizeof(lf), &lf) != sizeof(lf))
        return;

    CHARFORMAT2W cf = {};
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_FACE | CFM_CHARSET | CFM_SIZE;
    cf.bCharSet = DEFAULT_CHARSET;
    if (lf.lfFaceName[0])
        wcsncpy_s(cf.szFaceName, lf.lfFaceName, _TRUNCATE);

    HDC hdc = GetDC(edit);
    int dpiY = hdc ? GetDeviceCaps(hdc, LOGPIXELSY) : 96;
    if (hdc) ReleaseDC(edit, hdc);
    if (dpiY <= 0) dpiY = 96;
    int pxHeight = (lf.lfHeight < 0) ? -lf.lfHeight : lf.lfHeight;
    if (pxHeight > 0)
        cf.yHeight = MulDiv(pxHeight, 1440, dpiY);

    SendMessageW(edit, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf);
}

// Creates a multiline RichEdit control (with plain EDIT fallback) for Unicode
// notes entry without automatic URL click hijacking.
static HWND CreateUnicodeMultilineEdit(HWND parent, const std::wstring& text, DWORD style,
                                       int x, int y, int w, int h, int id)
{
    HWND edit = nullptr;
    if (IsRichEditAvailable())
    {
        edit = CreateControl(parent, MSFTEDIT_CLASS, L"", style, x, y, w, h, (HMENU)(INT_PTR)id);
        if (edit)
        {
            ApplyRichEditFont(edit);
            SetWindowTextW(edit, text.c_str());
        }
    }
    if (!edit)
        edit = CreateControl(parent, L"EDIT", text.c_str(), style, x, y, w, h, (HMENU)(INT_PTR)id);
    return edit;
}

// Creates a RichEdit control with URL detection enabled. Falls back to a plain
// EDIT when the RichEdit library is unavailable.
static HWND CreateLinkEdit(HWND parent, const std::wstring& text, DWORD style,
                           int x, int y, int w, int h, int id, bool wholeTextIsLink)
{
    HWND edit = nullptr;
    if (IsRichEditAvailable())
    {
        // The text is applied after EM_AUTOURLDETECT: URLs already present when
        // the message is sent are not detected.
        edit = CreateControl(parent, MSFTEDIT_CLASS, L"", style, x, y, w, h, (HMENU)(INT_PTR)id);
        if (edit)
        {
            ApplyRichEditFont(edit);
            SendMessageW(edit, EM_AUTOURLDETECT, TRUE, 0);
            SendMessageW(edit, EM_SETEVENTMASK, 0, ENM_LINK);
            SetWindowTextW(edit, text.c_str());
        }
    }
    if (!edit)
        edit = CreateControl(parent, L"EDIT", text.c_str(), style, x, y, w, h, (HMENU)(INT_PTR)id);
    if (edit && wholeTextIsLink)
    {
        SetPropW(edit, kLinkUrlProp, (HANDLE) new std::wstring(text));
        SetWindowSubclass(edit, LinkEditSubclassProc, 1, 0);
    }
    return edit;
}

// Handles EN_LINK notifications from link-enabled RichEdit controls.
static bool HandleLinkNotify(LPARAM lParam)
{
    NMHDR* nmhdr = (NMHDR*)lParam;
    if (!nmhdr || nmhdr->code != EN_LINK) return false;

    ENLINK* enlink = (ENLINK*)lParam;
    if (enlink->msg != WM_LBUTTONUP) return true;

    HWND edit = nmhdr->hwndFrom;
    const std::wstring* fixedUrl = (const std::wstring*)GetPropW(edit, kLinkUrlProp);
    if (fixedUrl && !fixedUrl->empty())
    {
        OpenUrl(GetParent(edit), *fixedUrl);
        return true;
    }

    // The character offsets in ENLINK are RichEdit positions, so the text has
    // to be read back through WM_GETTEXT: GetWindowTextW converts line breaks
    // to CRLF and would shift every offset after the first line.
    int len = (int)SendMessageW(edit, WM_GETTEXTLENGTH, 0, 0);
    if (len <= 0) return true;
    std::wstring text((size_t)len + 1, L'\0');
    int copied = (int)SendMessageW(edit, WM_GETTEXT, (WPARAM)(len + 1), (LPARAM)&text[0]);
    text.resize(copied > 0 ? (size_t)copied : 0);

    CHARRANGE range = enlink->chrg;
    if (range.cpMin < 0) range.cpMin = 0;
    if (range.cpMax > (LONG)text.size()) range.cpMax = (LONG)text.size();
    if (range.cpMax <= range.cpMin) return true;

    OpenUrl(GetParent(edit), text.substr((size_t)range.cpMin, (size_t)(range.cpMax - range.cpMin)));
    return true;
}

//
//  EDIT ENTRY DIALOG
//

bool EditPasswordDialog(HWND hwnd, int entryIndex)
{
    bool isNew = (entryIndex < 0);
    if (!isNew && (entryIndex >= (int)g_vault.entries.size()))
        return false;
    const uint64_t lockGen = g_vaultLockGeneration;

    const VaultEntry* src = isNew ? nullptr : &g_vault.entries[entryIndex];
    std::wstring title = isNew ? L"" : src->title;

    HWND dlg = CreateModalDialog(hwnd, isNew ? L"Add Password" : L"Edit Password", 620, 440, nullptr);
    if (!dlg) return false;

    HWND edUser = nullptr;
    HWND edPass = nullptr;
    HWND edUrl = nullptr;

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edTitle = CreateControl(dlg, L"EDIT", title.c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Username:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    edUser = CreateControl(dlg, L"EDIT", (isNew ? L"" : src->username).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_USERNAME);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Password:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    edPass = CreateControl(dlg, L"EDIT", (isNew ? L"" : src->password).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 100, y, 500, 24, (HMENU)IDC_ENTRY_PASSWORD);
    y += 40;

    CreateControl(dlg, L"STATIC", L"URL:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    edUrl = CreateControl(dlg, L"EDIT", (isNew ? L"" : src->url).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_URL);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Notes:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edNotes = CreateUnicodeMultilineEdit(dlg, isNew ? L"" : src->note,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL, 100, y, 500, 80, IDC_ENTRY_NOTES);
    y += 100;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND cmbCat = CreateCategoryCombo(dlg, g_vault.passwordCategories,
        isNew ? L"" : src->category, 100, y, 500, 200);
    y += 40;

    std::wstring lastUpdatedText = isNew ? L"Not saved yet" : FormatVaultTimestamp(src->modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 85, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 200, y, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 330, y, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto clearSensitiveInputs = [&]()
    {
        ScrubAndClearEditControl(edUser);
        ScrubAndClearEditControl(edPass);
        ScrubAndClearEditControl(edUrl);
        ScrubAndClearEditControl(edNotes);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        if (!g_vaultOpen || lockGen != g_vaultLockGeneration ||
            (!isNew && entryIndex >= (int)g_vault.entries.size()))
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }

        std::wstring t = GetControlText(edTitle);
        std::wstring u = GetControlText(edUser);
        std::wstring p = GetControlText(edPass);
        std::wstring url = GetControlText(edUrl);
        std::wstring n = GetControlText(edNotes);
        std::wstring c = GetSelectedCategory(cmbCat);
        WipeOnExit wipeP(p);
        WipeOnExit wipeN(n);

        if (t.empty())
        {
            MessageBoxW(d, L"Please enter a title.", L"Edit Password", MB_OK | MB_ICONWARNING);
            SetFocus(edTitle);
            return;
        }

        VaultEntry entry;
        if (!isNew)
            entry = g_vault.entries[entryIndex];

        entry.title = t;
        entry.type = 0;
        entry.note = n;
        entry.category = c;
        EnsureCategoryRegistered(c, 0);
        entry.username = u;
        entry.password = p;
        entry.url = url;
        uint64_t now = CurrentFileTimeUint64();
        if (isNew)
        {
            entry.hasAttachment = false;
            entry.createdAt = now;
        }
        entry.modifiedAt = now;

        if (isNew)
            g_vault.entries.push_back(std::move(entry));
        else
            g_vault.entries[entryIndex] = std::move(entry);

        clearSensitiveInputs();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edTitle);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  EDIT NOTE DIALOG
//

bool EditNoteDialog(HWND hwnd, int entryIndex)
{
    bool isNew = (entryIndex < 0);
    if (!isNew && (entryIndex >= (int)g_vault.entries.size()))
        return false;
    const uint64_t lockGen = g_vaultLockGeneration;

    const VaultEntry* src = isNew ? nullptr : &g_vault.entries[entryIndex];
    std::wstring title = isNew ? L"" : src->title;

    HWND dlg = CreateModalDialog(hwnd, isNew ? L"Add Note" : L"Edit Note", 620, 440, nullptr);
    if (!dlg) return false;

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edTitle = CreateControl(dlg, L"EDIT", title.c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Notes:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edNotes = CreateControl(dlg, L"EDIT", (isNew ? L"" : src->note).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN, 100, y, 500, 200, (HMENU)IDC_ENTRY_NOTES);
    y += 220;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND cmbCat = CreateCategoryCombo(dlg, g_vault.noteCategories,
        isNew ? L"" : src->category, 100, y, 500, 200);
    y += 40;

    std::wstring lastUpdatedText = isNew ? L"Not saved yet" : FormatVaultTimestamp(src->modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 85, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 200, y, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 330, y, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto clearSensitiveInputs = [&]()
    {
        ScrubAndClearEditControl(edNotes);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        if (!g_vaultOpen || lockGen != g_vaultLockGeneration ||
            (!isNew && entryIndex >= (int)g_vault.entries.size()))
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }

        std::wstring t = GetControlText(edTitle);
        std::wstring n = GetControlText(edNotes);
        std::wstring c = GetSelectedCategory(cmbCat);
        WipeOnExit wipeN(n);

        if (t.empty())
        {
            MessageBoxW(d, L"Please enter a title.", L"Edit Note", MB_OK | MB_ICONWARNING);
            SetFocus(edTitle);
            return;
        }

        VaultEntry entry;
        if (!isNew)
            entry = g_vault.entries[entryIndex];

        entry.title = t;
        entry.type = 1;
        entry.note = n;
        entry.category = c;
        EnsureCategoryRegistered(c, 1);
        uint64_t now = CurrentFileTimeUint64();
        if (isNew)
        {
            entry.hasAttachment = false;
            entry.createdAt = now;
        }
        entry.modifiedAt = now;

        if (isNew)
            g_vault.entries.push_back(std::move(entry));
        else
            g_vault.entries[entryIndex] = std::move(entry);

        clearSensitiveInputs();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edTitle);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  EDIT CREDIT CARD DIALOG
//

bool EditCreditCardDialog(HWND hwnd, int entryIndex)
{
    bool isNew = (entryIndex < 0);
    if (!isNew && (entryIndex >= (int)g_vault.entries.size()))
        return false;
    const uint64_t lockGen = g_vaultLockGeneration;

    const VaultEntry* src = isNew ? nullptr : &g_vault.entries[entryIndex];
    std::wstring title = isNew ? L"" : src->title;

    HWND dlg = CreateModalDialog(hwnd, isNew ? L"Add Credit Card" : L"Edit Credit Card", 620, 400, nullptr);
    if (!dlg) return false;

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND edTitle = CreateControl(dlg, L"EDIT", title.c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Card Number:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    bool hasExistingNumber = (!isNew && !src->cardNumber.empty());
    HWND edNumber = CreateControl(dlg, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        130, y, hasExistingNumber ? 240 : 470, 24, (HMENU)IDC_CARD_NUMBER);
    if (hasExistingNumber)
    {
        std::wstring hint = L"Blank keeps " + MaskCardNumber(src->cardNumber);
        CreateControl(dlg, L"STATIC", hint.c_str(), WS_CHILD | WS_VISIBLE, 380, y + 3, 220, 20, NULL);
    }
    y += 40;

    CreateControl(dlg, L"STATIC", L"Cardholder Name:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND edHolder = CreateControl(dlg, L"EDIT", (isNew ? L"" : src->cardholderName).c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_CARD_HOLDER);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Expiration (MM/YY):", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND edExp = CreateControl(dlg, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        130, y, 120, 24, (HMENU)IDC_CARD_EXPIRATION);
    if (!isNew && !src->cardExpiration.empty())
        CreateControl(dlg, L"STATIC", L"Saved; leave blank to keep", WS_CHILD | WS_VISIBLE, 260, y + 3, 340, 20, NULL);
    y += 40;

    CreateControl(dlg, L"STATIC", L"CVV:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND edCvv = CreateControl(dlg, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        130, y, 120, 24, (HMENU)IDC_CARD_CVV);
    if (!isNew && !src->cardCvv.empty())
        CreateControl(dlg, L"STATIC", L"Saved (hidden); blank to keep", WS_CHILD | WS_VISIBLE, 260, y + 3, 340, 20, NULL);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND cmbCat = CreateCategoryCombo(dlg, g_vault.cardCategories,
        isNew ? L"" : src->category, 130, y, 470, 200);
    y += 40;

    std::wstring lastUpdatedText = isNew ? L"Not saved yet" : FormatVaultTimestamp(src->modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 200, y, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 330, y, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto clearSensitiveInputs = [&]()
    {
        ScrubAndClearEditControl(edNumber);
        ScrubAndClearEditControl(edHolder);
        ScrubAndClearEditControl(edExp);
        ScrubAndClearEditControl(edCvv);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        if (!g_vaultOpen || lockGen != g_vaultLockGeneration ||
            (!isNew && entryIndex >= (int)g_vault.entries.size()))
        {
            clearSensitiveInputs();
            DestroyWindow(d);
            return;
        }

        std::wstring t = GetControlText(edTitle);
        std::wstring num = GetControlText(edNumber);
        std::wstring holder = GetControlText(edHolder);
        std::wstring exp = GetControlText(edExp);
        std::wstring cvv = GetControlText(edCvv);
        std::wstring c = GetSelectedCategory(cmbCat);
        WipeOnExit wipeNum(num);
        WipeOnExit wipeHolder(holder);
        WipeOnExit wipeExp(exp);
        WipeOnExit wipeCvv(cvv);

        if (t.empty())
        {
            MessageBoxW(d, L"Please enter a title.", L"Edit Credit Card", MB_OK | MB_ICONWARNING);
            SetFocus(edTitle);
            return;
        }

        VaultEntry entry;
        if (!isNew)
            entry = g_vault.entries[entryIndex];

        entry.title = t;
        entry.type = 3;
        if (isNew || !num.empty())
            entry.cardNumber = num;
        entry.cardholderName = holder;
        if (isNew || !exp.empty())
            entry.cardExpiration = exp;
        if (isNew || !cvv.empty())
            entry.cardCvv = cvv;
        entry.category = c;
        EnsureCategoryRegistered(c, 3);
        uint64_t now = CurrentFileTimeUint64();
        if (isNew)
        {
            entry.hasAttachment = false;
            entry.createdAt = now;
        }
        entry.modifiedAt = now;

        if (isNew)
            g_vault.entries.push_back(std::move(entry));
        else
            g_vault.entries[entryIndex] = std::move(entry);

        clearSensitiveInputs();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edTitle);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  EDIT ENTRY DISPATCHER
//

bool EditEntryDialog(HWND hwnd, int entryIndex, int defaultType)
{
    bool isNew = (entryIndex < 0);
    if (!isNew && (entryIndex >= (int)g_vault.entries.size()))
        return false;

    uint8_t type = isNew ? (uint8_t)defaultType : g_vault.entries[entryIndex].type;
    if (type == 1) return EditNoteDialog(hwnd, entryIndex);
    if (type == 3) return EditCreditCardDialog(hwnd, entryIndex);
    return EditPasswordDialog(hwnd, entryIndex);
}

//
//  GENERATE PASSWORD DIALOG
//

bool GeneratePasswordDialog(HWND hwnd)
{
    HWND dlg = CreateModalDialog(hwnd, L"Generate Password", 560, 440, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", L"Length:", WS_CHILD | WS_VISIBLE, 15, 15, 80, 20, NULL);
    HWND edLen = CreateControl(dlg, L"EDIT", L"20", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER, 100, 15, 80, 24, (HMENU)IDC_GEN_LENGTH);

    HWND chkUpper = CreateControl(dlg, L"BUTTON", L"Uppercase (A-Z)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 15, 55, 140, 22, (HMENU)IDC_GEN_UPPER);
    HWND chkLower = CreateControl(dlg, L"BUTTON", L"Lowercase (a-z)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 170, 55, 140, 22, (HMENU)IDC_GEN_LOWER);
    HWND chkDigits = CreateControl(dlg, L"BUTTON", L"Digits (0-9)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 325, 55, 120, 22, (HMENU)IDC_GEN_DIGITS);
    HWND chkSymbols = CreateControl(dlg, L"BUTTON", L"Symbols", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 15, 85, 120, 22, (HMENU)IDC_GEN_SYMBOLS);

    SendMessageW(chkUpper, BM_SETCHECK, BST_CHECKED, 0);
    SendMessageW(chkLower, BM_SETCHECK, BST_CHECKED, 0);
    SendMessageW(chkDigits, BM_SETCHECK, BST_CHECKED, 0);
    SendMessageW(chkSymbols, BM_SETCHECK, BST_CHECKED, 0);

    HWND chkPassphrase = CreateControl(dlg, L"BUTTON", L"Use Passphrase (random words)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 15, 120, 240, 22, (HMENU)IDC_GEN_PASSPHRASE);

    CreateControl(dlg, L"STATIC", L"Generated Password:", WS_CHILD | WS_VISIBLE, 15, 160, 150, 20, NULL);
    HWND edResult = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_READONLY, 15, 185, 530, 26, (HMENU)IDC_GEN_RESULT);

    RECT clientRect = {};
    GetClientRect(dlg, &clientRect);
    const int meterMargin = 15;
    const int meterWidth = (clientRect.right - clientRect.left) - 2 * meterMargin;
    HWND strengthMeter = CreateStrengthStatusBar(dlg, meterMargin, 230, meterWidth, 24, IDC_GEN_STRENGTH);
    SetStrengthMeter(strengthMeter, 0, L"Strength: 0 / 100");

    CreateControl(dlg, L"BUTTON", L"Copy to Clipboard", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 15, 350, 160, 32, (HMENU)IDC_GEN_COPY);
    CreateControl(dlg, L"BUTTON", L"Regenerate", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 190, 350, 130, 32, (HMENU)IDC_GEN_REGENERATE);
    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 335, 350, 110, 32, (HMENU)IDCANCEL);

    auto generate = [&]()
    {
        // SetWindowTextW on the result edit raises EN_CHANGE, which would
        // re-enter this lambda and overflow the stack.
        static bool generating = false;
        if (generating) return;
        generating = true;

        int len = _wtoi(GetControlText(edLen).c_str());
        if (len < PasswordGenerator::MinLength) len = PasswordGenerator::MinLength;
        if (len > PasswordGenerator::MaxLength) len = PasswordGenerator::MaxLength;

        bool upper = IsChecked(chkUpper);
        bool lower = IsChecked(chkLower);
        bool digits = IsChecked(chkDigits);
        bool symbols = IsChecked(chkSymbols);
        bool passphrase = IsChecked(chkPassphrase);

        std::wstring result;
        WipeOnExit wipeResult(result);
        if (passphrase)
            result = PasswordGenerator::GeneratePassphrase(6);
        else
            result = PasswordGenerator::Generate(len, upper, lower, digits, symbols);

        if (result.empty())
        {
            ScrubAndClearEditControl(edResult);
            SetStrengthMeter(strengthMeter, 0, L"Generation failed");
            generating = false;
            return;
        }

        SetWindowTextW(edResult, result.c_str());
        int score = PasswordGenerator::EstimateStrength(result);
        wchar_t strBuf[64] = {};
        swprintf_s(strBuf, L"Strength: %d / 100", score);
        SetStrengthMeter(strengthMeter, score, strBuf);
        generating = false;
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            ScrubAndClearEditControl(edResult);
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        int code = HIWORD(wParam);

        if (id == IDCANCEL)
        {
            ScrubAndClearEditControl(edResult);
            DestroyWindow(d);
            return;
        }
        if (id == IDC_GEN_COPY)
        {
            std::wstring pw = GetControlText(edResult);
            WipeOnExit wipePw(pw);
            if (pw.empty())
            {
                MessageBoxW(d, L"Generate a password first.", L"Generate Password", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(hwnd, pw))
                MessageBoxW(d, L"Password copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"Generate Password", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy password to clipboard safely. Please try again.",
                            L"Generate Password", MB_OK | MB_ICONERROR);
            return;
        }
        if (id == IDC_GEN_REGENERATE)
        {
            generate();
            return;
        }
        // Live regeneration when the options change.
        if (code == BN_CLICKED || code == EN_CHANGE)
            generate();
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    generate();
    SetFocus(edLen);
    RunModalDialog(dlg, hwnd);
    return true;
}

//
//  CHANGE MASTER PASSWORD DIALOG
//

bool ChangeMasterPasswordDialog(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return false;
    }

    const uint64_t lockGen = g_vaultLockGeneration;
    HWND dlg = CreateModalDialog(hwnd, L"Change Master Password", 560, 360, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", L"Current Password:", WS_CHILD | WS_VISIBLE, 15, 18, 135, 20, NULL);
    HWND edCurrent = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        155, 15, 385, 24, (HMENU)IDC_CHANGE_PW_CURRENT);

    CreateControl(dlg, L"STATIC", L"New Password:", WS_CHILD | WS_VISIBLE, 15, 58, 135, 20, NULL);
    HWND edNew = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        155, 55, 385, 24, (HMENU)IDC_CHANGE_PW_NEW);

    CreateControl(dlg, L"STATIC", L"Confirm Password:", WS_CHILD | WS_VISIBLE, 15, 98, 135, 20, NULL);
    HWND edConfirm = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
        155, 95, 385, 24, (HMENU)IDC_CHANGE_PW_CONFIRM);

    CreateControl(dlg, L"STATIC",
        L"Choose a strong password (minimum 12 characters).\nWARNING: If you lose the new master password, your vault CANNOT be recovered.",
        WS_CHILD | WS_VISIBLE, 15, 138, 525, 42, NULL);

    RECT clientRect = {};
    GetClientRect(dlg, &clientRect);
    const int meterMargin = 15;
    const int meterWidth = (clientRect.right - clientRect.left) - 2 * meterMargin;
    HWND strengthMeter = CreateStrengthStatusBar(dlg, meterMargin, 195, meterWidth, 24, IDC_CHANGE_PW_STRENGTH);
    SetStrengthMeter(strengthMeter, 0, L"Strength: 0 / 100");

    CreateControl(dlg, L"BUTTON", L"Change Password", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 130, 260, 150, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 300, 260, 120, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto updateStrength = [&]()
    {
        std::wstring pass = GetControlText(edNew);
        WipeOnExit wipePass(pass);
        int score = PasswordGenerator::EstimateStrength(pass);
        wchar_t strBuf[64] = {};
        swprintf_s(strBuf, L"Strength: %d / 100", score);
        SetStrengthMeter(strengthMeter, score, strBuf);
    };

    auto clearPasswords = [&]()
    {
        ScrubAndClearEditControl(edCurrent);
        ScrubAndClearEditControl(edNew);
        ScrubAndClearEditControl(edConfirm);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_CHANGE_PW_NEW && code == EN_CHANGE)
        {
            updateStrength();
            return;
        }
        if (id == IDCANCEL)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }

        std::wstring currentPw = GetControlText(edCurrent);
        std::wstring newPw = GetControlText(edNew);
        std::wstring confirmPw = GetControlText(edConfirm);
        WipeOnExit wipeCurrent(currentPw);
        WipeOnExit wipeNew(newPw);
        WipeOnExit wipeConfirm(confirmPw);

        if (currentPw.empty())
        {
            MessageBoxW(d, L"Please enter your current master password.", L"Change Master Password", MB_OK | MB_ICONWARNING);
            SetFocus(edCurrent);
            return;
        }
        if (newPw.empty())
        {
            MessageBoxW(d, L"Please enter a new master password.", L"Change Master Password", MB_OK | MB_ICONWARNING);
            SetFocus(edNew);
            return;
        }
        if (newPw != confirmPw)
        {
            MessageBoxW(d, L"New passwords do not match.", L"Change Master Password", MB_OK | MB_ICONWARNING);
            SetFocus(edConfirm);
            return;
        }
        if (newPw.size() < Vault::kMinMasterPasswordLength)
        {
            MessageBoxW(d, L"New master password must be at least 12 characters.", L"Change Master Password", MB_OK | MB_ICONWARNING);
            SetFocus(edNew);
            return;
        }
        if (IsWeakMasterPassword(newPw))
        {
            MessageBoxW(d, L"New master password is too weak. Avoid repeated characters, simple sequences, or common words.", L"Change Master Password", MB_OK | MB_ICONWARNING);
            SetFocus(edNew);
            return;
        }

        ProgressDialog pd;
        bool showProgress = GetVaultSaveWork(g_vault) >= 1024ull * 1024;
        if (showProgress)
            OpenProgressDialog(pd, d, L"Updating Vault");

        struct ChangeCtx { ProgressDialog* pd; } ctx = { &pd };
        VaultProgressFn progress = [](void* p, uint64_t done, uint64_t total)
        {
            auto* c = (ChangeCtx*)p;
            if (!c->pd) return;
            UpdateProgressDialog(*c->pd, done, total);
        };

        HCURSOR oldCursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        std::wstring err;
        bool ok = ChangeVaultMasterPassword(g_vaultPath, g_vault, currentPw, newPw, &err,
                                            showProgress ? progress : nullptr, &ctx);
        SetCursor(oldCursor);
        CloseProgressDialog(pd);

        if (!ok)
        {
            MessageBoxW(d, err.empty() ? L"Failed to change the master password." : err.c_str(),
                        L"Change Master Password", MB_OK | MB_ICONERROR);
            ScrubAndClearEditControl(edCurrent);
            SetFocus(edCurrent);
            return;
        }

        clearPasswords();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edCurrent);
    RunModalDialog(dlg, hwnd);
    if (result)
    {
        ResetInactivityTimer();
        ShowInfo(hwnd, L"Master password changed successfully.");
    }
    return result;
}

//
//  SETTINGS DIALOG
//

bool SettingsDialog(HWND hwnd)
{
    HWND dlg = CreateModalDialog(hwnd, L"Settings", 480, 310, nullptr);
    if (!dlg) return false;

    CreateControl(dlg, L"STATIC", L"Auto-lock after inactivity (minutes):", WS_CHILD | WS_VISIBLE, 15, 15, 280, 20, NULL);
    wchar_t inactBuf[16] = {};
    swprintf_s(inactBuf, L"%d", g_inactivityMinutes);
    HWND edInact = CreateControl(dlg, L"EDIT", inactBuf, WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER, 310, 15, 80, 24, (HMENU)IDC_SET_INACTIVITY);

    CreateControl(dlg, L"STATIC", L"Clear clipboard after (seconds):", WS_CHILD | WS_VISIBLE, 15, 55, 280, 20, NULL);
    wchar_t clipBuf[16] = {};
    swprintf_s(clipBuf, L"%d", g_clipboardTimeoutSeconds);
    HWND edClip = CreateControl(dlg, L"EDIT", clipBuf, WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER, 310, 55, 80, 24, (HMENU)IDC_SET_CLIPBOARD);

    HWND chkOverwrite = CreateControl(dlg, L"BUTTON", L"Confirm before overwriting files on upload",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 15, 95, 400, 22, (HMENU)IDC_SET_CONFIRM_OVERWRITE);
    SendMessageW(chkOverwrite, BM_SETCHECK, g_confirmOverwriteOnUpload ? BST_CHECKED : BST_UNCHECKED, 0);

    CreateControl(dlg, L"STATIC",
        L"Auto-lock: The vault will automatically lock after the specified\nperiod of inactivity. Decrypted data will be cleared from memory.",
        WS_CHILD | WS_VISIBLE, 15, 130, 450, 50, NULL);

    CreateControl(dlg, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 125, 230, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 245, 230, 110, 32, (HMENU)IDCANCEL);

    bool result = false;

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        int inact = _wtoi(GetControlText(edInact).c_str());
        if (inact < 1) inact = 1;
        if (inact > 1440) inact = 1440;
        g_inactivityMinutes = inact;

        int clip = _wtoi(GetControlText(edClip).c_str());
        if (clip < 5) clip = 5;
        if (clip > 3600) clip = 3600;
        g_clipboardTimeoutSeconds = clip;
        g_confirmOverwriteOnUpload = IsChecked(chkOverwrite);

        ResetInactivityTimer();
        result = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edInact);
    SendMessageW(edInact, EM_SETSEL, 0, -1);
    RunModalDialog(dlg, hwnd);
    return result;
}

//
//  EXPORT VAULT
//

void ExportVault(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }
    
    // Generate timestamp for filename
    std::wstring suggested = BuildVaultFileName(g_vault.name);
    wchar_t filePath[MAX_PATH] = {};
    wcsncpy_s(filePath, suggested.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Vault Files (*.mcsnv)\0*.mcsnv\0";
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"mcsnv";
    
    if (!GetSaveFileNameW(&ofn))
        return;

    // Large vaults take a while to write, so show progress.
    ProgressDialog pd;
    bool showProgress = GetVaultSaveWork(g_vault) >= 1024ull * 1024;
    if (showProgress)
        OpenProgressDialog(pd, hwnd, L"Exporting Vault");

    struct ExportCtx { ProgressDialog* pd; } ectx = { &pd };
    VaultProgressFn exportProgress = [](void* ctx, uint64_t done, uint64_t total)
    {
        auto* c = (ExportCtx*)ctx;
        if (!c->pd) return;
        UpdateProgressDialog(*c->pd, done, total);
    };

    bool saved = SaveVault(filePath, g_vault,
                           showProgress ? exportProgress : nullptr, &ectx);
    CloseProgressDialog(pd);
    if (!saved)
    {
        ShowError(hwnd, L"Failed to export vault. The original vault is preserved.");
        return;
    }
    
    ShowInfo(hwnd, L"Vault exported successfully.\nThe exported file includes the vault name and timestamp.");
}

//
//  IMPORT ENTRIES
//

static constexpr uint64_t kMaxCsvFileBytes = 10ULL * 1024 * 1024; // 10 MiB
static constexpr size_t kMaxCsvRows = 10000;
static constexpr size_t kMaxCsvFieldBytes = 64 * 1024; // 64 KiB

static void WipeNarrowString(std::string& s)
{
    if (!s.empty())
        SecureZeroMemory(&s[0], s.size());
    s.clear();
    s.shrink_to_fit();
}

static void WipeWideString(std::wstring& s)
{
    if (!s.empty())
        SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    s.clear();
    s.shrink_to_fit();
}

struct NarrowStringGuard
{
    std::string& s;
    explicit NarrowStringGuard(std::string& str) : s(str) {}
    ~NarrowStringGuard() { WipeNarrowString(s); }
};

struct CsvRecordsGuard
{
    std::vector<std::vector<std::string>>& records;
    explicit CsvRecordsGuard(std::vector<std::vector<std::string>>& r) : records(r) {}
    ~CsvRecordsGuard()
    {
        for (auto& rec : records)
        {
            for (auto& f : rec)
                WipeNarrowString(f);
            rec.clear();
        }
        records.clear();
        records.shrink_to_fit();
    }
};

// RFC 4180 CSV parser supporting quoted multiline fields, escaped quotes, and
// strict per-field/per-file row caps. Fails closed on unclosed quotes or caps.
enum class CsvParseStatus
{
    Ok,
    FieldTooLarge,
    TooManyRows,
    UnclosedQuote,
};

static CsvParseStatus ParseCsvRecords(const std::string& data,
                                      std::vector<std::vector<std::string>>& outRecords)
{
    outRecords.clear();
    std::vector<std::string> row;
    std::string field;
    NarrowStringGuard fieldGuard(field);
    bool inQuotes = false;
    bool sawContent = false;
    bool atFieldStart = true;

    auto finishField = [&]() -> bool
    {
        row.push_back(std::move(field));
        field.clear();
        atFieldStart = true;
        return true;
    };

    auto finishRow = [&]() -> CsvParseStatus
    {
        if (!sawContent && row.empty() && field.empty())
            return CsvParseStatus::Ok;
        finishField();
        if (outRecords.size() >= kMaxCsvRows)
            return CsvParseStatus::TooManyRows;
        outRecords.push_back(std::move(row));
        row.clear();
        sawContent = false;
        atFieldStart = true;
        return CsvParseStatus::Ok;
    };

    for (size_t i = 0; i < data.size(); ++i)
    {
        char c = data[i];
        if (inQuotes)
        {
            if (c == '"')
            {
                if (i + 1 < data.size() && data[i + 1] == '"')
                {
                    if (field.size() >= kMaxCsvFieldBytes)
                        return CsvParseStatus::FieldTooLarge;
                    field += '"';
                    ++i;
                }
                else
                {
                    inQuotes = false;
                }
            }
            else
            {
                if (field.size() >= kMaxCsvFieldBytes)
                    return CsvParseStatus::FieldTooLarge;
                field += c;
            }
            sawContent = true;
        }
        else
        {
            if (c == '"' && atFieldStart)
            {
                inQuotes = true;
                atFieldStart = false;
                sawContent = true;
            }
            else if (c == ',')
            {
                sawContent = true;
                finishField();
            }
            else if (c == '\r' || c == '\n')
            {
                if (c == '\r' && i + 1 < data.size() && data[i + 1] == '\n')
                    ++i;
                CsvParseStatus st = finishRow();
                if (st != CsvParseStatus::Ok)
                    return st;
            }
            else
            {
                if (field.size() >= kMaxCsvFieldBytes)
                    return CsvParseStatus::FieldTooLarge;
                field += c;
                atFieldStart = false;
                sawContent = true;
            }
        }
    }

    if (inQuotes)
        return CsvParseStatus::UnclosedQuote;
    if (sawContent || !row.empty() || !field.empty())
    {
        CsvParseStatus st = finishRow();
        if (st != CsvParseStatus::Ok)
            return st;
    }

    // Scrub any partially accumulated row if unused (row was moved on success).
    for (auto& f : row)
        WipeNarrowString(f);
    return CsvParseStatus::Ok;
}

// Trim leading/trailing whitespace from a string.
static std::string TrimString(const std::string& s)
{
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

void ImportEntriesDialog(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }

    // Step 1: Let user pick a CSV file
    std::vector<wchar_t> fileBuf(MAX_PATH, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf.data();
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"csv";

    if (!GetOpenFileNameW(&ofn))
        return;
    std::wstring csvPath(fileBuf.data());

    // Step 2: Open safely (reject symlinks/reparse points and oversized files)
    HANDLE hFile = CreateFileW(
        csvPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        ShowError(hwnd, L"Could not open the selected file.");
        return;
    }

    BY_HANDLE_FILE_INFORMATION fi = {};
    LARGE_INTEGER fileSize = {};
    if (!GetFileInformationByHandle(hFile, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < 0)
    {
        CloseHandle(hFile);
        ShowError(hwnd, L"The selected path must be a regular file (not a directory or link).");
        return;
    }
    if ((uint64_t)fileSize.QuadPart > kMaxCsvFileBytes)
    {
        CloseHandle(hFile);
        ShowError(hwnd, L"The CSV file is too large (maximum 10 MB).");
        return;
    }

    std::string rawCsv;
    NarrowStringGuard rawCsvGuard(rawCsv);
    if (fileSize.QuadPart > 0)
    {
        rawCsv.resize((size_t)fileSize.QuadPart);
        size_t totalRead = 0;
        while (totalRead < rawCsv.size())
        {
            DWORD chunk = (DWORD)std::min<size_t>(64 * 1024, rawCsv.size() - totalRead);
            DWORD got = 0;
            if (!ReadFile(hFile, &rawCsv[totalRead], chunk, &got, nullptr) || got == 0)
            {
                CloseHandle(hFile);
                ShowError(hwnd, L"Could not read the selected CSV file.");
                return;
            }
            totalRead += got;
        }
    }
    CloseHandle(hFile);

    if (rawCsv.find('\0') != std::string::npos)
    {
        ShowError(hwnd, L"The CSV file contains invalid null bytes.");
        return;
    }

    // Strip UTF-8 BOM if present
    if (rawCsv.size() >= 3 &&
        (unsigned char)rawCsv[0] == 0xEF &&
        (unsigned char)rawCsv[1] == 0xBB &&
        (unsigned char)rawCsv[2] == 0xBF)
    {
        rawCsv.erase(0, 3);
    }

    std::vector<std::vector<std::string>> records;
    CsvRecordsGuard recordsGuard(records);
    CsvParseStatus parseStatus = ParseCsvRecords(rawCsv, records);
    WipeNarrowString(rawCsv);

    if (parseStatus == CsvParseStatus::FieldTooLarge)
    {
        ShowError(hwnd, L"A CSV field exceeds the maximum allowed size (64 KB).");
        return;
    }
    if (parseStatus == CsvParseStatus::TooManyRows)
    {
        ShowError(hwnd, L"The CSV file exceeds the maximum allowed row count (10,000 rows).");
        return;
    }
    if (parseStatus == CsvParseStatus::UnclosedQuote)
    {
        ShowError(hwnd, L"The CSV file is malformed (unclosed quoted field).");
        return;
    }

    if (records.empty())
    {
        ShowError(hwnd, L"The CSV file is empty.");
        return;
    }

    // Parse header to determine column mapping
    std::vector<std::string> lowerHeader;
    for (auto& h : records[0])
    {
        std::string lh;
        lh.reserve(h.size());
        for (char c : h) lh += (char)tolower((unsigned char)c);
        lowerHeader.push_back(TrimString(lh));
        WipeNarrowString(lh);
    }

    // Map column names to indices
    int colTitle = -1, colUser = -1, colPass = -1, colUrl = -1,
        colNote = -1, colCat = -1, colTags = -1;
    for (size_t i = 0; i < lowerHeader.size(); ++i)
    {
        const std::string& h = lowerHeader[i];
        if (h == "title" || h == "name") colTitle = (int)i;
        else if (h == "username" || h == "user") colUser = (int)i;
        else if (h == "password") colPass = (int)i;
        else if (h == "url" || h == "website") colUrl = (int)i;
        else if (h == "note" || h == "notes") colNote = (int)i;
        else if (h == "category" || h == "folder") colCat = (int)i;
        else if (h == "tags" || h == "tag") colTags = (int)i;
    }
    for (auto& h : lowerHeader) WipeNarrowString(h);
    lowerHeader.clear();

    if (colTitle < 0)
    {
        ShowError(hwnd, L"CSV must have a 'title' (or 'name') column.");
        return;
    }

    // Parse data rows (self-wiping on scope exit)
    struct ImportRow
    {
        std::wstring title;
        std::wstring username;
        std::wstring password;
        std::wstring url;
        std::wstring note;
        std::wstring category;
        std::vector<std::wstring> tags;

        ImportRow() = default;
        ImportRow(ImportRow&&) noexcept = default;
        ImportRow& operator=(ImportRow&&) noexcept = default;
        ImportRow(const ImportRow&) = delete;
        ImportRow& operator=(const ImportRow&) = delete;

        ~ImportRow()
        {
            WipeWideString(title);
            WipeWideString(username);
            WipeWideString(password);
            WipeWideString(url);
            WipeWideString(note);
            WipeWideString(category);
            for (auto& t : tags)
                WipeWideString(t);
            tags.clear();
            tags.shrink_to_fit();
        }
    };
    std::vector<ImportRow> rows;
    int skippedCount = 0;

    for (size_t r = 1; r < records.size(); ++r)
    {
        auto& fields = records[r];
        if (fields.size() < (size_t)(colTitle + 1))
        {
            ++skippedCount;
            continue;
        }

        ImportRow row;
        auto getTrimmedField = [&](int idx) -> std::wstring
        {
            if (idx < 0 || (size_t)idx >= fields.size()) return L"";
            std::string trimmed = TrimString(fields[idx]);
            NarrowStringGuard trimmedGuard(trimmed);
            return Utf8ToWide(trimmed);
        };
        auto getRawField = [&](int idx) -> std::wstring
        {
            if (idx < 0 || (size_t)idx >= fields.size()) return L"";
            return Utf8ToWide(fields[idx]);
        };

        row.title = getTrimmedField(colTitle);
        if (row.title.empty())
        {
            ++skippedCount;
            continue;
        }
        row.username = getTrimmedField(colUser);
        row.password = getRawField(colPass);
        row.url = getTrimmedField(colUrl);
        row.note = getRawField(colNote);
        row.category = getTrimmedField(colCat);

        if (colTags >= 0 && (size_t)colTags < fields.size())
        {
            std::string tagStr = TrimString(fields[colTags]);
            NarrowStringGuard tagStrGuard(tagStr);
            // Tags are semicolon-separated to avoid CSV comma conflict
            size_t pos = 0;
            while (pos < tagStr.size())
            {
                size_t next = tagStr.find(';', pos);
                if (next == std::string::npos) next = tagStr.size();
                std::string t = TrimString(tagStr.substr(pos, next - pos));
                NarrowStringGuard tGuard(t);
                if (!t.empty())
                    row.tags.push_back(Utf8ToWide(t));
                pos = next + 1;
            }
        }

        rows.push_back(std::move(row));
    }

    // Raw parsed CSV is no longer needed; wipe it before displaying UI.
    for (auto& rec : records)
    {
        for (auto& f : rec)
            WipeNarrowString(f);
        rec.clear();
    }
    records.clear();
    records.shrink_to_fit();

    if (rows.empty())
    {
        ShowError(hwnd, L"No valid entries found in the CSV file.");
        return;
    }

    // Step 3: Show preview and confirm
    wchar_t msg[1024] = {};
    swprintf_s(msg, L"Import %d entr%hs from:\n%ls\n\n"
        L"%d row%hs skipped (missing title or malformed).\n\n"
        L"Existing entries with the same title will be skipped.\n"
        L"Click Yes to import, No to cancel.",
        (int)rows.size(), rows.size() == 1 ? "y" : "ies",
        csvPath.c_str(),
        skippedCount, skippedCount == 1 ? " was" : "s were");

    int result = MessageBoxW(hwnd, msg, L"Import Entries", MB_YESNO | MB_ICONQUESTION);
    if (result != IDYES)
        return;

    // Step 4: Import entries (skip duplicates by title)
    const size_t prevEntryCount = g_vault.entries.size();
    const size_t prevCategoryCount = g_vault.passwordCategories.size();
    int imported = 0;
    int duplicates = 0;
    for (auto& row : rows)
    {
        // Check for existing entry with same title
        bool exists = false;
        for (auto& e : g_vault.entries)
        {
            if (e.title == row.title)
            {
                exists = true;
                break;
            }
        }
        if (exists)
        {
            ++duplicates;
            continue;
        }

        VaultEntry entry;
        entry.title = std::move(row.title);
        entry.type = 0; // password entry
        entry.username = std::move(row.username);
        entry.password = std::move(row.password);
        entry.url = std::move(row.url);
        entry.note = std::move(row.note);
        entry.category = std::move(row.category);
        EnsureCategoryRegistered(entry.category, 0);
        entry.tags = std::move(row.tags);
        entry.favorite = false;
        entry.hasAttachment = false;
        uint64_t now = CurrentFileTimeUint64();
        entry.createdAt = now;
        entry.modifiedAt = now;
        g_vault.entries.push_back(std::move(entry));
        ++imported;
    }
    rows.clear();
    rows.shrink_to_fit();

    // Step 5: Save the vault; roll back imported entries on failure
    if (imported > 0)
    {
        if (!SaveVaultWithProgress(hwnd, L"Saving"))
        {
            for (size_t i = prevEntryCount; i < g_vault.entries.size(); ++i)
            {
                auto& e = g_vault.entries[i];
                WipeWideString(e.title);
                WipeWideString(e.username);
                WipeWideString(e.password);
                WipeWideString(e.url);
                WipeWideString(e.note);
                WipeWideString(e.category);
                for (auto& t : e.tags)
                    WipeWideString(t);
                e.tags.clear();
            }
            if (g_vault.entries.size() > prevEntryCount)
                g_vault.entries.erase(g_vault.entries.begin() + (ptrdiff_t)prevEntryCount, g_vault.entries.end());
            if (g_vault.passwordCategories.size() > prevCategoryCount)
                g_vault.passwordCategories.resize(prevCategoryCount);

            ShowError(hwnd, L"Saving the vault failed. Imported entries were rolled back and the original vault is preserved.");
            return;
        }
        RefreshFolderCombo();
        RefreshList();
        UpdateStatus();
    }

    wchar_t doneMsg[512] = {};
    swprintf_s(doneMsg, L"Imported %d entr%hs. %d duplicate%hs skipped.",
        imported, imported == 1 ? "y" : "ies",
        duplicates, duplicates == 1 ? "" : "s");
    ShowInfo(hwnd, doneMsg);
}

//
//  CSV IMPORT / EXPORT (per tab: Passwords, Notes, Credit Cards)
//

struct CsvTypeInfo
{
    uint8_t entryType;
    int tabIndex;
    const wchar_t* pluralLower;
    const wchar_t* singularLower;
    const wchar_t* titlePlural;
    const wchar_t* fileSlug;
    const char* headerLine;
    const wchar_t* headerDisplay;
    size_t expectedColumns;
};

static CsvTypeInfo GetCsvTypeInfo(uint8_t entryType)
{
    if (entryType == 1)
        return { 1, 2, L"notes", L"note", L"Notes", L"notes",
                 "Title;Notes;Category;LastUpdated",
                 L"Title;Notes;Category;LastUpdated", 4 };
    if (entryType == 3)
        return { 3, 3, L"credit cards", L"credit card", L"Credit Cards", L"credit_cards",
                 "Title;CardNumber;CardholderName;Expiration;CVV;Notes;Category;LastUpdatedAt",
                 L"Title;CardNumber;CardholderName;Expiration;CVV;Notes;Category;LastUpdatedAt", 8 };
    return { 0, 1, L"passwords", L"password", L"Passwords", L"passwords",
             "Title;Username;Password;URL;Notes;Category;LastUpdated",
             L"Title;Username;Password;URL;Notes;Category;LastUpdated", 7 };
}

static void AppendCsvField(std::string& out, const std::string& field, bool first)
{
    if (!first)
        out += ';';

    // Neutralize spreadsheet formula injection (=, +, -, @, TAB, CR).
    std::string safeField = field;
    NarrowStringGuard safeGuard(safeField);
    if (!safeField.empty())
    {
        unsigned char c0 = (unsigned char)safeField[0];
        if (c0 == '=' || c0 == '+' || c0 == '-' || c0 == '@' || c0 == '\t' || c0 == '\r')
            safeField.insert(safeField.begin(), '\'');
    }

    bool needsQuote = false;
    for (char c : safeField)
    {
        if (c == ';' || c == '"' || c == '\r' || c == '\n')
        {
            needsQuote = true;
            break;
        }
    }
    if (!needsQuote)
    {
        out += safeField;
        return;
    }
    out += '"';
    for (char c : safeField)
    {
        if (c == '"')
            out += "\"\"";
        else
            out += c;
    }
    out += '"';
}

static void AppendCsvWideField(std::string& out, const std::wstring& value, bool first)
{
    std::string utf8 = WideToUtf8(value);
    NarrowStringGuard guard(utf8);
    AppendCsvField(out, utf8, first);
}

// Escapes backslashes and line breaks so multi-line notes stay on a single row
// and round-trip losslessly when re-imported.
static std::wstring EscapeSingleRowNote(const std::wstring& note)
{
    std::wstring out;
    out.reserve(note.size());
    for (size_t i = 0; i < note.size(); ++i)
    {
        wchar_t c = note[i];
        if (c == L'\\')
        {
            out += L"\\\\";
        }
        else if (c == L'\r')
        {
            if (i + 1 < note.size() && note[i + 1] == L'\n')
                ++i;
            out += L"\\n";
        }
        else if (c == L'\n')
        {
            out += L"\\n";
        }
        else
        {
            out += c;
        }
    }
    return out;
}

static std::wstring UnescapeSingleRowNote(const std::wstring& escaped)
{
    std::wstring out;
    out.reserve(escaped.size());
    for (size_t i = 0; i < escaped.size(); ++i)
    {
        wchar_t c = escaped[i];
        if (c == L'\\' && i + 1 < escaped.size())
        {
            wchar_t next = escaped[i + 1];
            if (next == L'\\')
            {
                out += L'\\';
                ++i;
                continue;
            }
            if (next == L'n')
            {
                out += L"\r\n";
                ++i;
                continue;
            }
            if (next == L'r')
            {
                out += L'\r';
                ++i;
                continue;
            }
        }
        out += c;
    }
    return out;
}

// Flattens any unexpected CR/LF in single-line fields so every record stays on one row.
static std::wstring StripLineBreaks(const std::wstring& s)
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

enum class SemicolonCsvStatus
{
    Ok,
    FieldTooLarge,
    TooManyRows,
    UnclosedQuote,
    MultilineRecord,
};

// Semicolon-delimited single-row CSV parser. Rejects unclosed quotes, multiline
// records, and oversized fields/files.
static SemicolonCsvStatus ParseSemicolonCsvRecords(const std::string& data,
                                                   std::vector<std::vector<std::string>>& outRecords)
{
    outRecords.clear();
    std::vector<std::string> row;
    std::string field;
    NarrowStringGuard fieldGuard(field);
    bool inQuotes = false;
    bool sawContent = false;
    bool atFieldStart = true;

    auto finishField = [&]()
    {
        row.push_back(std::move(field));
        field.clear();
        atFieldStart = true;
    };

    auto finishRow = [&]() -> SemicolonCsvStatus
    {
        if (!sawContent && row.empty() && field.empty())
            return SemicolonCsvStatus::Ok;
        finishField();
        if (outRecords.size() >= kMaxCsvRows)
            return SemicolonCsvStatus::TooManyRows;
        outRecords.push_back(std::move(row));
        row.clear();
        sawContent = false;
        atFieldStart = true;
        return SemicolonCsvStatus::Ok;
    };

    for (size_t i = 0; i < data.size(); ++i)
    {
        char c = data[i];
        if (inQuotes)
        {
            if (c == '"')
            {
                if (i + 1 < data.size() && data[i + 1] == '"')
                {
                    if (field.size() >= kMaxCsvFieldBytes)
                        return SemicolonCsvStatus::FieldTooLarge;
                    field += '"';
                    ++i;
                }
                else
                {
                    inQuotes = false;
                }
            }
            else if (c == '\r' || c == '\n')
            {
                return SemicolonCsvStatus::MultilineRecord;
            }
            else
            {
                if (field.size() >= kMaxCsvFieldBytes)
                    return SemicolonCsvStatus::FieldTooLarge;
                field += c;
            }
            sawContent = true;
        }
        else
        {
            if (c == '"' && atFieldStart)
            {
                inQuotes = true;
                atFieldStart = false;
                sawContent = true;
            }
            else if (c == ';')
            {
                sawContent = true;
                finishField();
            }
            else if (c == '\r' || c == '\n')
            {
                if (c == '\r' && i + 1 < data.size() && data[i + 1] == '\n')
                    ++i;
                SemicolonCsvStatus st = finishRow();
                if (st != SemicolonCsvStatus::Ok)
                    return st;
            }
            else
            {
                if (field.size() >= kMaxCsvFieldBytes)
                    return SemicolonCsvStatus::FieldTooLarge;
                field += c;
                atFieldStart = false;
                sawContent = true;
            }
        }
    }

    if (inQuotes)
        return SemicolonCsvStatus::UnclosedQuote;
    if (sawContent || !row.empty() || !field.empty())
    {
        SemicolonCsvStatus st = finishRow();
        if (st != SemicolonCsvStatus::Ok)
            return st;
    }

    for (auto& f : row)
        WipeNarrowString(f);
    return SemicolonCsvStatus::Ok;
}

static std::string ToLowerTrimmed(const std::string& raw)
{
    std::string trimmed = TrimString(raw);
    NarrowStringGuard guard(trimmed);
    std::string lower;
    lower.reserve(trimmed.size());
    for (char c : trimmed)
        lower += (char)tolower((unsigned char)c);
    return lower;
}

static bool ValidateCsvHeader(uint8_t entryType, const std::vector<std::string>& headerRow)
{
    static const char* const kPasswordCols[] = {
        "title", "username", "password", "url", "notes", "category", "lastupdated"
    };
    static const char* const kNoteCols[] = {
        "title", "notes", "category", "lastupdated"
    };
    static const char* const kCardCols[] = {
        "title", "cardnumber", "cardholdername", "expiration", "cvv", "notes", "category", "lastupdatedat"
    };

    const char* const* expected = kPasswordCols;
    size_t expectedCount = sizeof(kPasswordCols) / sizeof(kPasswordCols[0]);
    if (entryType == 1)
    {
        expected = kNoteCols;
        expectedCount = sizeof(kNoteCols) / sizeof(kNoteCols[0]);
    }
    else if (entryType == 3)
    {
        expected = kCardCols;
        expectedCount = sizeof(kCardCols) / sizeof(kCardCols[0]);
    }

    if (headerRow.size() != expectedCount)
        return false;
    for (size_t i = 0; i < expectedCount; ++i)
    {
        std::string col = ToLowerTrimmed(headerRow[i]);
        NarrowStringGuard colGuard(col);
        if (col != expected[i])
            return false;
    }
    return true;
}

static bool ParseFixedDigits(const std::string& s, size_t pos, size_t count, unsigned& outVal)
{
    if (pos + count > s.size()) return false;
    unsigned v = 0;
    for (size_t i = 0; i < count; ++i)
    {
        char c = s[pos + i];
        if (c < '0' || c > '9') return false;
        v = v * 10u + (unsigned)(c - '0');
    }
    outVal = v;
    return true;
}

// Parses timestamps written by FormatVaultTimestamp ("YYYY-MM-DD HH:MM:SS"),
// ISO 8601 ("YYYY-MM-DDTHH:MM:SS[Z]"), date-only ("YYYY-MM-DD"), or raw
// Windows FILETIME UTC ticks. Returns 0 when empty or invalid.
static uint64_t ParseVaultTimestamp(const std::string& raw)
{
    std::string s = TrimString(raw);
    if (s.empty()) return 0;

    bool allDigits = true;
    for (char c : s)
    {
        if (c < '0' || c > '9') { allDigits = false; break; }
    }
    if (allDigits)
    {
        uint64_t ticks = 0;
        for (char c : s)
        {
            uint64_t d = (uint64_t)(c - '0');
            if (ticks > (UINT64_MAX - d) / 10ULL) return 0;
            ticks = ticks * 10ULL + d;
        }
        return ticks;
    }

    unsigned year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    bool isUtc = false;
    if (s.size() >= 10 && s[4] == '-' && s[7] == '-')
    {
        if (!ParseFixedDigits(s, 0, 4, year) ||
            !ParseFixedDigits(s, 5, 2, month) ||
            !ParseFixedDigits(s, 8, 2, day))
            return 0;

        if (s.size() == 10)
        {
            hour = minute = second = 0;
        }
        else if ((s.size() == 19 || (s.size() == 20 && (s[19] == 'Z' || s[19] == 'z'))) &&
                 (s[10] == ' ' || s[10] == 'T' || s[10] == 't') &&
                 s[13] == ':' && s[16] == ':')
        {
            if (!ParseFixedDigits(s, 11, 2, hour) ||
                !ParseFixedDigits(s, 14, 2, minute) ||
                !ParseFixedDigits(s, 17, 2, second))
                return 0;
            isUtc = (s.size() == 20);
        }
        else
        {
            return 0;
        }
    }
    else
    {
        return 0;
    }

    if (year < 1601 || year > 9999 || month < 1 || month > 12 ||
        day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59)
        return 0;

    SYSTEMTIME st = {};
    st.wYear = (WORD)year;
    st.wMonth = (WORD)month;
    st.wDay = (WORD)day;
    st.wHour = (WORD)hour;
    st.wMinute = (WORD)minute;
    st.wSecond = (WORD)second;

    FILETIME ftParsed = {};
    if (!SystemTimeToFileTime(&st, &ftParsed))
        return 0;

    if (isUtc)
        return FileTimeToUint64(ftParsed);

    // Match FormatVaultTimestamp's FileTimeToLocalFileTime conversion.
    FILETIME ftUtc = {};
    if (!LocalFileTimeToFileTime(&ftParsed, &ftUtc))
        return 0;
    return FileTimeToUint64(ftUtc);
}

static void WipeVaultEntryFields(VaultEntry& e)
{
    WipeWideString(e.title);
    WipeWideString(e.username);
    WipeWideString(e.password);
    WipeWideString(e.url);
    WipeWideString(e.note);
    WipeWideString(e.category);
    WipeWideString(e.cardNumber);
    WipeWideString(e.cardholderName);
    WipeWideString(e.cardExpiration);
    WipeWideString(e.cardCvv);
    for (auto& t : e.tags)
        WipeWideString(t);
    e.tags.clear();
    e.tags.shrink_to_fit();
}

static std::wstring BuildExportCsvFileName(const std::wstring& vaultName, uint8_t entryType)
{
    CsvTypeInfo info = GetCsvTypeInfo(entryType);
    time_t now = time(nullptr);
    struct tm tmbuf;
    localtime_s(&tmbuf, &now);

    std::wstring base = SanitizeVaultFileName(vaultName);
    wchar_t fileName[MAX_PATH] = {};
    swprintf_s(fileName, MAX_PATH, L"%s_%s_%04d%02d%02d_%02d%02d%02d.csv",
        base.c_str(), info.fileSlug,
        tmbuf.tm_year + 1900, tmbuf.tm_mon + 1, tmbuf.tm_mday,
        tmbuf.tm_hour, tmbuf.tm_min, tmbuf.tm_sec);
    return fileName;
}

static bool WriteAllBytesToHandle(HANDLE hFile, const char* data, size_t size)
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

static bool WriteCsvFileAtomic(const std::wstring& destPath, const std::string& utf8Body, std::wstring& outError)
{
    DWORD existingAttrs = GetFileAttributesW(destPath.c_str());
    if (existingAttrs != INVALID_FILE_ATTRIBUTES &&
        (existingAttrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
    {
        outError = L"The destination path must be a regular file (not a directory or link).";
        return false;
    }

    uint8_t randBytes[8] = {};
    if (!GenerateRandomBytes(randBytes, sizeof(randBytes)))
    {
        outError = L"Could not generate a temporary filename for export.";
        return false;
    }
    wchar_t suffix[32] = {};
    swprintf_s(suffix, L".%02x%02x%02x%02x%02x%02x%02x%02x.tmp",
        randBytes[0], randBytes[1], randBytes[2], randBytes[3],
        randBytes[4], randBytes[5], randBytes[6], randBytes[7]);
    std::wstring tmpPath = destPath + suffix;

    HANDLE hFile = CreateFileW(
        tmpPath.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        outError = L"Could not create the CSV file at the selected location.";
        return false;
    }

    static const char kUtf8Bom[3] = { '\xEF', '\xBB', '\xBF' };
    bool ok = WriteAllBytesToHandle(hFile, kUtf8Bom, sizeof(kUtf8Bom)) &&
              WriteAllBytesToHandle(hFile, utf8Body.data(), utf8Body.size()) &&
              FlushFileBuffers(hFile) != FALSE;
    CloseHandle(hFile);

    if (!ok)
    {
        SecureDeleteFile(tmpPath);
        outError = L"Failed to write the CSV file.";
        return false;
    }

    if (!MoveFileExW(tmpPath.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        SecureDeleteFile(tmpPath);
        outError = L"Could not replace the destination CSV file.";
        return false;
    }
    return true;
}

void ExportCsvForType(HWND hwnd, uint8_t entryType)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }
    const uint64_t lockGen = g_vaultLockGeneration;
    const CsvTypeInfo info = GetCsvTypeInfo(entryType);

    wchar_t warnMsg[512] = {};
    swprintf_s(warnMsg,
        L"WARNING: The exported CSV file containing your %s will NOT be encrypted.\n\n"
        L"Anyone with access to this file will be able to read all exported data in plain text.\n"
        L"Values starting with =, +, -, @, TAB, or CR are prefixed with ' for spreadsheet safety.\n\n"
        L"Do you want to continue?",
        info.pluralLower);
    std::wstring warnTitle = std::wstring(L"Export ") + info.titlePlural + L" (CSV)";
    if (MessageBoxW(hwnd, warnMsg, warnTitle.c_str(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    std::wstring suggested = BuildExportCsvFileName(g_vault.name, entryType);
    wchar_t filePath[MAX_PATH] = {};
    wcsncpy_s(filePath, suggested.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"csv";

    if (!GetSaveFileNameW(&ofn))
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    std::string csv;
    NarrowStringGuard csvGuard(csv);
    csv.reserve(4096);

    csv += info.headerLine;
    csv += "\r\n";

    size_t exportedCount = 0;
    for (const auto& e : g_vault.entries)
    {
        if (e.type != entryType) continue;

        std::wstring titleStr = StripLineBreaks(e.title);
        std::wstring noteStr = EscapeSingleRowNote(e.note);
        std::wstring catStr = StripLineBreaks(e.category);
        std::wstring lastUpdatedStr = FormatVaultTimestamp(e.modifiedAt);

        AppendCsvWideField(csv, titleStr, true);
        if (entryType == 1)
        {
            AppendCsvWideField(csv, noteStr, false);
            AppendCsvWideField(csv, catStr, false);
            AppendCsvWideField(csv, lastUpdatedStr, false);
        }
        else if (entryType == 3)
        {
            std::wstring cardNum = StripLineBreaks(e.cardNumber);
            std::wstring cardHolder = StripLineBreaks(e.cardholderName);
            std::wstring cardExp = StripLineBreaks(e.cardExpiration);
            std::wstring cardCvv = StripLineBreaks(e.cardCvv);

            AppendCsvWideField(csv, cardNum, false);
            AppendCsvWideField(csv, cardHolder, false);
            AppendCsvWideField(csv, cardExp, false);
            AppendCsvWideField(csv, cardCvv, false);
            AppendCsvWideField(csv, noteStr, false);
            AppendCsvWideField(csv, catStr, false);
            AppendCsvWideField(csv, lastUpdatedStr, false);

            WipeWideString(cardNum);
            WipeWideString(cardHolder);
            WipeWideString(cardExp);
            WipeWideString(cardCvv);
        }
        else
        {
            std::wstring userStr = StripLineBreaks(e.username);
            std::wstring passStr = StripLineBreaks(e.password);
            std::wstring urlStr = StripLineBreaks(e.url);

            AppendCsvWideField(csv, userStr, false);
            AppendCsvWideField(csv, passStr, false);
            AppendCsvWideField(csv, urlStr, false);
            AppendCsvWideField(csv, noteStr, false);
            AppendCsvWideField(csv, catStr, false);
            AppendCsvWideField(csv, lastUpdatedStr, false);

            WipeWideString(userStr);
            WipeWideString(passStr);
            WipeWideString(urlStr);
        }
        csv += "\r\n";

        WipeWideString(titleStr);
        WipeWideString(noteStr);
        WipeWideString(catStr);
        WipeWideString(lastUpdatedStr);
        ++exportedCount;
    }

    std::wstring writeErr;
    bool ok = WriteCsvFileAtomic(filePath, csv, writeErr);
    WipeNarrowString(csv);

    if (!ok)
    {
        ShowError(hwnd, writeErr.empty() ? L"Failed to export CSV file." : writeErr);
        return;
    }

    wchar_t doneMsg[1024] = {};
    swprintf_s(doneMsg,
        L"Exported %zu %s entr%hs to:\n%s\n\nReminder: This CSV file is NOT encrypted.",
        exportedCount, info.singularLower,
        exportedCount == 1 ? "y" : "ies",
        filePath);
    ShowInfo(hwnd, doneMsg);
}

static std::wstring BuildExportKdbxFileName(const std::wstring& vaultName, uint8_t entryType)
{
    CsvTypeInfo info = GetCsvTypeInfo(entryType);
    time_t now = time(nullptr);
    struct tm tmbuf;
    localtime_s(&tmbuf, &now);

    std::wstring base = SanitizeVaultFileName(vaultName);
    wchar_t fileName[MAX_PATH] = {};
    swprintf_s(fileName, MAX_PATH, L"%s_%s_%04d%02d%02d_%02d%02d%02d.kdbx",
        base.c_str(), info.fileSlug,
        tmbuf.tm_year + 1900, tmbuf.tm_mon + 1, tmbuf.tm_mday,
        tmbuf.tm_hour, tmbuf.tm_min, tmbuf.tm_sec);
    return fileName;
}

static bool PromptKdbxPasswordDialog(HWND hwnd, const CsvTypeInfo& info, std::wstring& outPassword)
{
    outPassword.clear();
    std::wstring dlgTitle = std::wstring(L"Export ") + info.titlePlural + L" (KeePass KDBX)";
    HWND dlg = CreateModalDialog(hwnd, dlgTitle.c_str(), 520, 290, nullptr);
    if (!dlg) return false;

    std::wstring intro = std::wstring(L"Choose a password (minimum 12 characters) to encrypt the exported ") +
        info.pluralLower + L" KDBX v4.1 file (Argon2id + AES-256).";
    CreateControl(dlg, L"STATIC", intro.c_str(), WS_CHILD | WS_VISIBLE, 15, 15, 485, 34, NULL);

    CreateControl(dlg, L"STATIC", L"Password:", WS_CHILD | WS_VISIBLE, 15, 62, 120, 20, NULL);
    HWND edPass = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 140, 60, 360, 24, (HMENU)IDC_VAULT_PASSWORD);

    CreateControl(dlg, L"STATIC", L"Confirm Password:", WS_CHILD | WS_VISIBLE, 15, 98, 120, 20, NULL);
    HWND edConfirm = CreateControl(dlg, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, 140, 96, 360, 24, (HMENU)IDC_VAULT_PASSWORD_CONFIRM);

    RECT clientRect = {};
    GetClientRect(dlg, &clientRect);
    const int meterMargin = 15;
    const int meterWidth = (clientRect.right - clientRect.left) - 2 * meterMargin;
    HWND strengthMeter = CreateStrengthStatusBar(dlg, meterMargin, 140, meterWidth, 24, IDC_VAULT_STRENGTH);
    SetStrengthMeter(strengthMeter, 0, L"Strength: 0 / 100");

    CreateControl(dlg, L"BUTTON", L"Export", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 145, 200, 110, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 270, 200, 110, 32, (HMENU)IDCANCEL);

    bool ok = false;

    auto updateStrength = [&]()
    {
        std::wstring pass = GetControlText(edPass);
        WipeOnExit wipePass(pass);
        int score = PasswordGenerator::EstimateStrength(pass);
        wchar_t strBuf[64] = {};
        swprintf_s(strBuf, L"Strength: %d / 100", score);
        SetStrengthMeter(strengthMeter, score, strBuf);
    };

    auto clearPasswords = [&]()
    {
        ScrubAndClearEditControl(edPass);
        ScrubAndClearEditControl(edConfirm);
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_VAULT_PASSWORD && code == EN_CHANGE)
        {
            updateStrength();
            return;
        }
        if (id == IDCANCEL)
        {
            clearPasswords();
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        std::wstring pass = GetControlText(edPass);
        std::wstring confirm = GetControlText(edConfirm);
        WipeOnExit wipePass(pass);
        WipeOnExit wipeConfirm(confirm);

        if (pass.empty())
        {
            MessageBoxW(d, L"Please enter a password for the KDBX file.", dlgTitle.c_str(), MB_OK | MB_ICONWARNING);
            SetFocus(edPass);
            return;
        }
        if (pass.size() < Vault::kMinMasterPasswordLength)
        {
            MessageBoxW(d, L"KDBX password must be at least 12 characters.", dlgTitle.c_str(), MB_OK | MB_ICONWARNING);
            SetFocus(edPass);
            return;
        }
        if (pass != confirm)
        {
            MessageBoxW(d, L"Passwords do not match.", dlgTitle.c_str(), MB_OK | MB_ICONWARNING);
            SetFocus(edConfirm);
            return;
        }

        outPassword = pass;
        clearPasswords();
        ok = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edPass);
    RunModalDialog(dlg, hwnd);
    return ok;
}

void ExportKdbxForType(HWND hwnd, uint8_t entryType)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }
    const uint64_t lockGen = g_vaultLockGeneration;
    const CsvTypeInfo info = GetCsvTypeInfo(entryType);

    std::wstring exportPassword;
    WipeOnExit wipePassword(exportPassword);
    if (!PromptKdbxPasswordDialog(hwnd, info, exportPassword))
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    std::wstring suggested = BuildExportKdbxFileName(g_vault.name, entryType);
    wchar_t filePath[MAX_PATH] = {};
    wcsncpy_s(filePath, suggested.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"KeePass KDBX Files (*.kdbx)\0*.kdbx\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"kdbx";

    if (!GetSaveFileNameW(&ofn))
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    size_t exportedCount = 0;
    std::wstring writeErr;
    HCURSOR oldCursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    bool ok = ExportVaultCategoryToKdbx(g_vault, entryType, exportPassword, filePath, exportedCount, writeErr);
    SetCursor(oldCursor);

    if (!ok)
    {
        ShowError(hwnd, writeErr.empty() ? L"Failed to export KeePass KDBX file." : writeErr);
        return;
    }

    wchar_t doneMsg[1024] = {};
    swprintf_s(doneMsg,
        L"Exported %zu %s entr%hs to:\n%s\n\nFormat: KeePass KDBX v4.1 (Argon2id + AES-256)",
        exportedCount, info.singularLower,
        exportedCount == 1 ? "y" : "ies",
        filePath);
    ShowInfo(hwnd, doneMsg);
}

void ImportCsvForType(HWND hwnd, uint8_t entryType)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }
    const uint64_t lockGen = g_vaultLockGeneration;
    const CsvTypeInfo info = GetCsvTypeInfo(entryType);

    wchar_t warnMsg[512] = {};
    swprintf_s(warnMsg,
        L"WARNING: Importing %s from CSV will DELETE ALL existing %s entries in this vault "
        L"and replace them with ONLY the newly imported %s entries.\n\n"
        L"Entries in other tabs will not be affected.\n\n"
        L"Do you want to continue?",
        info.pluralLower, info.pluralLower, info.pluralLower);
    std::wstring warnTitle = std::wstring(L"Import ") + info.titlePlural + L" (CSV)";
    if (MessageBoxW(hwnd, warnMsg, warnTitle.c_str(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    std::vector<wchar_t> fileBuf(MAX_PATH, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf.data();
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"csv";

    if (!GetOpenFileNameW(&ofn))
        return;

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    std::wstring csvPath(fileBuf.data());
    HANDLE hFile = CreateFileW(
        csvPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        ShowError(hwnd, L"Could not open the selected file.");
        return;
    }

    BY_HANDLE_FILE_INFORMATION fi = {};
    LARGE_INTEGER fileSize = {};
    if (!GetFileInformationByHandle(hFile, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < 0)
    {
        CloseHandle(hFile);
        ShowError(hwnd, L"The selected path must be a regular file (not a directory or link).");
        return;
    }
    if ((uint64_t)fileSize.QuadPart > kMaxCsvFileBytes)
    {
        CloseHandle(hFile);
        ShowError(hwnd, L"The CSV file is too large (maximum 10 MB).");
        return;
    }

    std::string rawCsv;
    NarrowStringGuard rawCsvGuard(rawCsv);
    if (fileSize.QuadPart > 0)
    {
        rawCsv.resize((size_t)fileSize.QuadPart);
        size_t totalRead = 0;
        while (totalRead < rawCsv.size())
        {
            DWORD chunk = (DWORD)std::min<size_t>(64 * 1024, rawCsv.size() - totalRead);
            DWORD got = 0;
            if (!ReadFile(hFile, &rawCsv[totalRead], chunk, &got, nullptr) || got == 0)
            {
                CloseHandle(hFile);
                ShowError(hwnd, L"Could not read the selected CSV file.");
                return;
            }
            totalRead += got;
        }
    }
    CloseHandle(hFile);

    if (rawCsv.find('\0') != std::string::npos)
    {
        ShowError(hwnd, L"The CSV file contains invalid null bytes.");
        return;
    }

    if (rawCsv.size() >= 3 &&
        (unsigned char)rawCsv[0] == 0xEF &&
        (unsigned char)rawCsv[1] == 0xBB &&
        (unsigned char)rawCsv[2] == 0xBF)
    {
        rawCsv.erase(0, 3);
    }

    auto warnInvalidStructure = [&](const std::wstring& reason)
    {
        std::wstring msg = reason +
            L"\n\nExpected structure:\n" + info.headerDisplay +
            L"\n\nFields must be separated by a single ';', with one record per row.\n"
            L"Import was cancelled and existing entries were NOT modified.";
        MessageBoxW(hwnd, msg.c_str(), warnTitle.c_str(), MB_OK | MB_ICONWARNING);
    };

    std::vector<std::vector<std::string>> records;
    CsvRecordsGuard recordsGuard(records);
    SemicolonCsvStatus parseStatus = ParseSemicolonCsvRecords(rawCsv, records);
    WipeNarrowString(rawCsv);

    if (parseStatus == SemicolonCsvStatus::FieldTooLarge)
    {
        warnInvalidStructure(L"A CSV field exceeds the maximum allowed size (64 KB).");
        return;
    }
    if (parseStatus == SemicolonCsvStatus::TooManyRows)
    {
        warnInvalidStructure(L"The CSV file exceeds the maximum allowed row count (10,000 rows).");
        return;
    }
    if (parseStatus == SemicolonCsvStatus::UnclosedQuote)
    {
        warnInvalidStructure(L"The CSV file is malformed (unclosed quoted field).");
        return;
    }
    if (parseStatus == SemicolonCsvStatus::MultilineRecord)
    {
        warnInvalidStructure(L"Each record must be on a single row (multiline quoted records are not allowed).");
        return;
    }
    if (records.empty())
    {
        warnInvalidStructure(L"The CSV file is empty.");
        return;
    }

    if (!ValidateCsvHeader(entryType, records[0]))
    {
        warnInvalidStructure(L"The CSV file header does not match the required structure.");
        return;
    }

    if (records.size() < 2)
    {
        warnInvalidStructure(L"The CSV file contains no entry rows.");
        return;
    }

    struct TabImportRow
    {
        std::wstring title;
        std::wstring username;
        std::wstring password;
        std::wstring url;
        std::wstring note;
        std::wstring category;
        std::wstring cardNumber;
        std::wstring cardholderName;
        std::wstring cardExpiration;
        std::wstring cardCvv;
        uint64_t modifiedAt = 0;

        TabImportRow() = default;
        TabImportRow(TabImportRow&&) noexcept = default;
        TabImportRow& operator=(TabImportRow&&) noexcept = default;
        TabImportRow(const TabImportRow&) = delete;
        TabImportRow& operator=(const TabImportRow&) = delete;

        ~TabImportRow()
        {
            WipeWideString(title);
            WipeWideString(username);
            WipeWideString(password);
            WipeWideString(url);
            WipeWideString(note);
            WipeWideString(category);
            WipeWideString(cardNumber);
            WipeWideString(cardholderName);
            WipeWideString(cardExpiration);
            WipeWideString(cardCvv);
        }
    };

    std::vector<TabImportRow> rows;
    rows.reserve(records.size() - 1);

    for (size_t r = 1; r < records.size(); ++r)
    {
        auto& fields = records[r];
        if (fields.size() != info.expectedColumns)
        {
            wchar_t errBuf[256] = {};
            swprintf_s(errBuf,
                L"Row %zu has %zu field%hs, but %zu %hs required.",
                r + 1, fields.size(), fields.size() == 1 ? "" : "s",
                info.expectedColumns, info.expectedColumns == 1 ? "is" : "are");
            warnInvalidStructure(errBuf);
            return;
        }

        auto getTrimmedField = [&](size_t idx) -> std::wstring
        {
            std::string trimmed = TrimString(fields[idx]);
            NarrowStringGuard trimmedGuard(trimmed);
            return Utf8ToWide(trimmed);
        };
        auto getRawField = [&](size_t idx) -> std::wstring
        {
            return Utf8ToWide(fields[idx]);
        };

        TabImportRow row;
        row.title = getTrimmedField(0);
        if (row.title.empty())
        {
            wchar_t errBuf[160] = {};
            swprintf_s(errBuf, L"Row %zu is missing a required Title value.", r + 1);
            warnInvalidStructure(errBuf);
            return;
        }

        size_t lastUpdatedIdx = info.expectedColumns - 1;
        if (entryType == 1)
        {
            std::wstring rawNote = getRawField(1);
            row.note = UnescapeSingleRowNote(rawNote);
            WipeWideString(rawNote);
            row.category = getTrimmedField(2);
        }
        else if (entryType == 3)
        {
            row.cardNumber = getTrimmedField(1);
            row.cardholderName = getTrimmedField(2);
            row.cardExpiration = getTrimmedField(3);
            row.cardCvv = getTrimmedField(4);
            std::wstring rawNote = getRawField(5);
            row.note = UnescapeSingleRowNote(rawNote);
            WipeWideString(rawNote);
            row.category = getTrimmedField(6);
        }
        else
        {
            row.username = getTrimmedField(1);
            row.password = getRawField(2);
            row.url = getTrimmedField(3);
            std::wstring rawNote = getRawField(4);
            row.note = UnescapeSingleRowNote(rawNote);
            WipeWideString(rawNote);
            row.category = getTrimmedField(5);
        }

        std::string rawTs = TrimString(fields[lastUpdatedIdx]);
        NarrowStringGuard tsGuard(rawTs);
        if (!rawTs.empty())
        {
            row.modifiedAt = ParseVaultTimestamp(rawTs);
            if (row.modifiedAt == 0)
            {
                wchar_t errBuf[192] = {};
                swprintf_s(errBuf, L"Row %zu has an invalid timestamp in the last column.", r + 1);
                warnInvalidStructure(errBuf);
                return;
            }
        }

        rows.push_back(std::move(row));
    }

    for (auto& rec : records)
    {
        for (auto& f : rec)
            WipeNarrowString(f);
        rec.clear();
    }
    records.clear();
    records.shrink_to_fit();

    if (!g_vaultOpen || lockGen != g_vaultLockGeneration)
        return;

    // Partition existing entries without copying attachments so rollback is exact and cheap.
    const std::vector<std::wstring> prevCategories = CategoriesForType(entryType);
    std::vector<bool> wasTargetType;
    wasTargetType.reserve(g_vault.entries.size());
    std::vector<VaultEntry> removedEntries;
    std::vector<VaultEntry> nextEntries;
    nextEntries.reserve(g_vault.entries.size() + rows.size());

    for (auto& e : g_vault.entries)
    {
        bool match = (e.type == entryType);
        wasTargetType.push_back(match);
        if (match)
            removedEntries.push_back(std::move(e));
        else
            nextEntries.push_back(std::move(e));
    }
    const size_t keptCount = nextEntries.size();

    const uint64_t now = CurrentFileTimeUint64();
    const size_t importedCount = rows.size();
    for (auto& row : rows)
    {
        VaultEntry entry;
        entry.type = entryType;
        entry.title = std::move(row.title);
        entry.username = std::move(row.username);
        entry.password = std::move(row.password);
        entry.url = std::move(row.url);
        entry.note = std::move(row.note);
        entry.category = std::move(row.category);
        entry.cardNumber = std::move(row.cardNumber);
        entry.cardholderName = std::move(row.cardholderName);
        entry.cardExpiration = std::move(row.cardExpiration);
        entry.cardCvv = std::move(row.cardCvv);
        entry.hasAttachment = false;
        uint64_t ts = (row.modifiedAt != 0) ? row.modifiedAt : now;
        entry.createdAt = ts;
        entry.modifiedAt = ts;
        EnsureCategoryRegistered(entry.category, entryType);
        nextEntries.push_back(std::move(entry));
    }
    rows.clear();
    rows.shrink_to_fit();

    g_vault.entries = std::move(nextEntries);

    if (!SaveVaultWithProgress(hwnd, L"Saving"))
    {
        // Wipe newly imported entries and restore the exact previous order.
        std::vector<VaultEntry> current = std::move(g_vault.entries);
        for (size_t i = keptCount; i < current.size(); ++i)
            WipeVaultEntryFields(current[i]);

        std::vector<VaultEntry> restored;
        restored.reserve(wasTargetType.size());
        size_t keptIdx = 0;
        size_t removedIdx = 0;
        for (bool wasTarget : wasTargetType)
        {
            if (wasTarget)
                restored.push_back(std::move(removedEntries[removedIdx++]));
            else
                restored.push_back(std::move(current[keptIdx++]));
        }
        g_vault.entries = std::move(restored);
        CategoriesForType(entryType) = prevCategories;

        ShowError(hwnd, L"Saving the vault failed. Existing entries were restored and the original vault is preserved.");
        return;
    }

    for (auto& oldEntry : removedEntries)
        WipeVaultEntryFields(oldEntry);
    removedEntries.clear();

    SelectTab(info.tabIndex);

    wchar_t doneMsg[512] = {};
    swprintf_s(doneMsg,
        L"Replaced existing %s with %zu imported %s entr%hs.",
        info.pluralLower, importedCount, info.singularLower,
        importedCount == 1 ? "y" : "ies");
    ShowInfo(hwnd, doneMsg);
}

//
//  MANAGE CATEGORIES DIALOG (per tab)
//

void ManageCategoriesDialog(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"No vault is open. Open a vault first.");
        return;
    }

    // Categories are independent per tab: Files (type 2), Passwords (type 0), Notes (type 1) and Credit Cards (type 3).
    const uint8_t catType = (g_activeTab == 0) ? 2 : ((g_activeTab == 2) ? 1 : ((g_activeTab == 3) ? 3 : 0));
    auto& cats = CategoriesForType(catType);

    HWND hDlg = CreateModalDialog(hwnd, L"Manage Categories", 540, 470, nullptr);
    if (!hDlg) return;

    HWND hList = CreateControl(hDlg, L"ListBox", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
        15, 15, 510, 320, (HMENU)IDC_FOLDER_LIST);

    auto reloadList = [&](int select)
    {
        SendMessageW(hList, LB_RESETCONTENT, 0, 0);
        for (size_t i = 0; i < cats.size(); ++i)
            SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)cats[i].c_str());
        if (select >= 0 && select < (int)cats.size())
            SendMessageW(hList, LB_SETCURSEL, select, 0);
    };
    reloadList(-1);

    CreateControl(hDlg, L"Button", L"Add",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 15, 380, 100, 32, (HMENU)IDC_FOLDER_ADD);
    CreateControl(hDlg, L"Button", L"Rename",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 125, 380, 100, 32, (HMENU)IDC_FOLDER_RENAME);
    CreateControl(hDlg, L"Button", L"Delete",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 235, 380, 100, 32, (HMENU)IDC_FOLDER_DELETE);
    CreateControl(hDlg, L"Button", L"OK",
        WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 355, 380, 70, 32, (HMENU)IDOK);
    CreateControl(hDlg, L"Button", L"Cancel",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 445, 380, 80, 32, (HMENU)IDCANCEL);

    bool modified = false;

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
        {
            DestroyWindow(d);
            return;
        }

        if (id == IDC_FOLDER_ADD)
        {
            std::wstring name;
            if (!PromptForText(d, L"Add Category", L"Category name:", L"", name))
                return;
            if (name.empty())
                return;
            for (const auto& f : cats)
            {
                if (f == name)
                {
                    MessageBoxW(d, L"A category with that name already exists.", L"Add Category", MB_OK | MB_ICONWARNING);
                    return;
                }
            }
            cats.push_back(name);
            modified = true;
            reloadList((int)cats.size() - 1);
            return;
        }

        if (id == IDC_FOLDER_RENAME)
        {
            int sel = (int)SendMessageW(hList, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR || sel >= (int)cats.size())
            {
                MessageBoxW(d, L"Select a category to rename.", L"Rename Category", MB_OK | MB_ICONWARNING);
                return;
            }
            std::wstring oldName = cats[sel];
            std::wstring newName;
            if (!PromptForText(d, L"Rename Category", L"New category name:", oldName, newName))
                return;
            if (newName.empty() || newName == oldName)
                return;
            for (size_t i = 0; i < cats.size(); ++i)
            {
                if (i != (size_t)sel && cats[i] == newName)
                {
                    MessageBoxW(d, L"A category with that name already exists.", L"Rename Category", MB_OK | MB_ICONWARNING);
                    return;
                }
            }
            for (auto& e : g_vault.entries)
            {
                if (e.type != catType) continue;
                if (e.category == oldName)
                    e.category = newName;
                else if (e.category.size() > oldName.size() &&
                         e.category.compare(0, oldName.size(), oldName) == 0 &&
                         e.category[oldName.size()] == L'\\')
                    e.category = newName + e.category.substr(oldName.size());
            }
            for (size_t i = 0; i < cats.size(); ++i)
            {
                if (i == (size_t)sel) continue;
                if (cats[i].size() > oldName.size() &&
                    cats[i].compare(0, oldName.size(), oldName) == 0 &&
                    cats[i][oldName.size()] == L'\\')
                    cats[i] = newName + cats[i].substr(oldName.size());
            }
            cats[sel] = newName;
            if (catType == 2)
                RenameFolderTimestampsPrefix(oldName, newName);
            modified = true;
            reloadList(sel);
            return;
        }

        if (id == IDC_FOLDER_DELETE)
        {
            int sel = (int)SendMessageW(hList, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR || sel >= (int)cats.size())
            {
                MessageBoxW(d, L"Select a category to delete.", L"Delete Category", MB_OK | MB_ICONWARNING);
                return;
            }
            std::wstring catName = cats[sel];
            int count = 0;
            for (const auto& e : g_vault.entries)
            {
                if (e.type != catType) continue;
                if (e.category == catName ||
                    (e.category.size() > catName.size() &&
                     e.category.compare(0, catName.size(), catName) == 0 &&
                     e.category[catName.size()] == L'\\'))
                    ++count;
            }
            wchar_t warn[512] = {};
            swprintf_s(warn, L"Delete category \"%ls\"?\n\n%d entr%hs will be moved to \"No Category\".",
                catName.c_str(), count, count == 1 ? "y" : "ies");
            if (MessageBoxW(d, warn, L"Delete Category", MB_YESNO | MB_ICONWARNING) != IDYES)
                return;

            for (auto& e : g_vault.entries)
            {
                if (e.type != catType) continue;
                if (e.category == catName ||
                    (e.category.size() > catName.size() &&
                     e.category.compare(0, catName.size(), catName) == 0 &&
                     e.category[catName.size()] == L'\\'))
                    e.category.clear();
            }
            for (size_t i = cats.size(); i-- > 0; )
            {
                if (i == (size_t)sel) continue;
                if (cats[i].size() > catName.size() &&
                    cats[i].compare(0, catName.size(), catName) == 0 &&
                    cats[i][catName.size()] == L'\\')
                    cats.erase(cats.begin() + i);
            }
            cats.erase(cats.begin() + sel);
            if (catType == 2)
                RemoveFolderTimestampsIn(catName);
            modified = true;
            reloadList(sel < (int)cats.size() ? sel : (int)cats.size() - 1);
            return;
        }
    };

    SetPropW(hDlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(hList);
    RunModalDialog(hDlg, hwnd);

    if (modified)
    {
        if (!SaveVaultWithProgress(hwnd, L"Saving"))
            ShowError(hwnd, L"Category changes were made but saving the vault failed.");
        else
        {
            if (g_folderFilterIndex > (int)cats.size())
                g_folderFilterIndex = 0;
            RefreshFolderCombo();
            RefreshList();
            UpdateStatus();
        }
    }
}

//
//  UPLOAD FOLDER
//

struct FolderUploadInfo
{
    std::wstring relPath;
    uint64_t createdAt = 0;
    uint64_t modifiedAt = 0;
};

static void CollectFilesRecursive(const std::wstring& dir, const std::wstring& relDir,
                                  std::vector<std::pair<std::wstring, std::wstring>>& out,
                                  std::vector<FolderUploadInfo>* outFolders = nullptr)
{
    WIN32_FIND_DATAW fd = {};
    std::wstring pattern = dir + L"\\*";
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE)
        return;

    do
    {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..")
            continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        {
            std::wstring subRel = relDir.empty() ? name : (relDir + L"\\" + name);
            if (outFolders)
            {
                FolderUploadInfo info;
                info.relPath = subRel;
                info.createdAt = FileTimeToUint64(fd.ftCreationTime);
                info.modifiedAt = FileTimeToUint64(fd.ftLastWriteTime);
                outFolders->push_back(std::move(info));
            }
            CollectFilesRecursive(full, subRel, out, outFolders);
        }
        else
        {
            out.emplace_back(full, relDir);
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

struct UploadItem
{
    std::wstring path;
    std::wstring category;
};

// Progress state shared by the encryption and save callbacks of one upload.
struct UploadProgressCtx
{
    ProgressDialog* pd = nullptr;
    uint64_t encryptTotal = 0;
    uint64_t saveTotal = 0;
    uint64_t encryptDone = 0;
};

static void UploadEncryptProgress(void* ctx, uint64_t done, uint64_t total)
{
    auto* c = (UploadProgressCtx*)ctx;
    if (!c->pd) return;
    UNREFERENCED_PARAMETER(total);
    UpdateProgressDialog(*c->pd, c->encryptDone + done, c->encryptTotal + c->saveTotal);
}

static void UploadSaveProgress(void* ctx, uint64_t done, uint64_t total)
{
    auto* c = (UploadProgressCtx*)ctx;
    if (!c->pd) return;
    // The save reports its own byte total; scale it onto the share of the bar
    // reserved for writing the vault file.
    uint64_t saveDone = 0;
    if (total > 0)
        saveDone = (uint64_t)((double)done / (double)total * (double)c->saveTotal);
    UpdateProgressDialog(*c->pd, c->encryptDone + saveDone, c->encryptTotal + c->saveTotal);
}

// Display name of a file entry, matching what the Files tab shows.
static std::wstring GetEntryDisplayFileName(const VaultEntry& e)
{
    if (!e.fileName.empty())
    {
        size_t slash = e.fileName.find_last_of(L"\\/");
        return (slash == std::wstring::npos) ? e.fileName : e.fileName.substr(slash + 1);
    }
    return e.title;
}

// Finds an existing file entry in the same folder with the same name
// (case-insensitive), or -1 when there is none.
static int FindExistingFileEntry(const std::wstring& category, const std::wstring& name)
{
    for (size_t i = 0; i < g_vault.entries.size(); ++i)
    {
        const auto& e = g_vault.entries[i];
        if (e.type != 2) continue;
        if (e.category != category) continue;
        if (_wcsicmp(GetEntryDisplayFileName(e).c_str(), name.c_str()) == 0)
            return (int)i;
    }
    return -1;
}

// Encrypts the given files into the vault and persists it. A progress bar is
// shown when the upload is large enough to take noticeable time.
static int UploadFiles(HWND hwnd, const std::vector<UploadItem>& items, std::wstring& lastError)
{
    // Work out how much data will be processed so the bar can show a percentage.
    uint64_t totalBytes = 0;
    for (const auto& item : items)
    {
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (!GetFileAttributesExW(item.path.c_str(), GetFileExInfoStandard, &fad))
            continue;
        uint64_t size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
        totalBytes += size;
    }

    const uint64_t kProgressThreshold = 1024ull * 1024; // 1 MB
    bool showProgress = totalBytes >= kProgressThreshold || items.size() > 1;

    ProgressDialog pd;
    UploadProgressCtx ctx;
    if (showProgress)
    {
        if (OpenProgressDialog(pd, hwnd, L"Uploading"))
            ctx.pd = &pd;
    }

    int added = 0;
    for (const auto& item : items)
    {
        const std::wstring& path = item.path;

        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad))
        {
            lastError = L"Could not read: " + path;
            continue;
        }
        if (fad.nFileSizeHigh == 0 && fad.nFileSizeLow == 0)
        {
            lastError = L"File is empty: " + path;
            continue;
        }

        VaultEntry entry;
        entry.type = 2;
        size_t nameSlash = path.find_last_of(L"\\/");
        entry.title = (nameSlash == std::wstring::npos) ? path : path.substr(nameSlash + 1);
        entry.fileName = path;
        entry.category = item.category;
        uint64_t nowTs = CurrentFileTimeUint64();
        entry.createdAt = FileTimeToUint64(fad.ftCreationTime);
        entry.modifiedAt = FileTimeToUint64(fad.ftLastWriteTime);
        if (entry.createdAt == 0) entry.createdAt = nowTs;
        if (entry.modifiedAt == 0) entry.modifiedAt = nowTs;

        int existingIndex = FindExistingFileEntry(entry.category, entry.title);
        if (existingIndex >= 0 && g_confirmOverwriteOnUpload)
        {
            std::wstring msg = L"A file named \"" + entry.title +
                L"\" already exists in this folder.\n\nOverwrite it with the selected file?";
            HWND promptOwner = pd.dlg ? pd.dlg : hwnd;
            if (MessageBoxW(promptOwner, msg.c_str(), L"Upload File",
                            MB_YESNO | MB_ICONQUESTION) != IDYES)
                continue;
        }

        if (!GenerateRandomBytes(entry.fileId, 16))
        {
            lastError = L"Failed to generate a random attachment id.";
            continue;
        }

        if (ctx.pd)
            UpdateProgressDialog(*ctx.pd, ctx.encryptDone, ctx.encryptTotal + ctx.saveTotal);

        if (!EncryptAttachmentFile(g_vault, path, entry.fileId, 16, entry,
                                   ctx.pd ? UploadEncryptProgress : nullptr, &ctx))
        {
            lastError = L"Failed to encrypt: " + path;
            continue;
        }

        uint64_t size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
        ctx.encryptDone += size;
        ctx.encryptTotal += size;

        EnsureCategoryRegistered(entry.category, 2);
        if (existingIndex >= 0)
        {
            // Replace the existing entry's attachment in place so its position,
            // favorite flag and tags are preserved.
            VaultEntry& existing = g_vault.entries[(size_t)existingIndex];
            SecureZeroMemory(existing.fileData.data(), existing.fileData.size());
            existing.fileData.clear();
            existing.fileStorage = entry.fileStorage;
            existing.fileSize = entry.fileSize;
            memcpy(existing.fileNonce, entry.fileNonce, sizeof(existing.fileNonce));
            memcpy(existing.fileTag, entry.fileTag, sizeof(existing.fileTag));
            memcpy(existing.fileId, entry.fileId, sizeof(existing.fileId));
            existing.hasAttachment = entry.hasAttachment;
            existing.fileName = entry.fileName;
            existing.title = entry.title;
            existing.category = entry.category;
            if (existing.createdAt == 0)
                existing.createdAt = entry.createdAt;
            existing.modifiedAt = entry.modifiedAt;
        }
        else
        {
            g_vault.entries.push_back(entry);
        }
        TouchFolderModified(entry.category, entry.modifiedAt);
        ++added;
    }

    if (added > 0)
    {
        // Reserve the second half of the bar for writing the vault file, which
        // has to copy every attachment already stored in the vault.
        ctx.saveTotal = GetVaultSaveWork(g_vault);

        if (ctx.pd)
            UpdateProgressDialog(*ctx.pd, ctx.encryptDone, ctx.encryptTotal + ctx.saveTotal);

        if (!SaveVault(g_vaultPath, g_vault,
                       ctx.pd ? UploadSaveProgress : nullptr, &ctx))
        {
            lastError = L"Failed to save vault. Uploaded files not persisted.";
        }
    }

    CloseProgressDialog(pd);
    return added;
}

void UploadFolderAction(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }

    // The uploaded folder is created inside the folder currently open on the
    // Files tab (root when no folder is open).
    std::wstring parentFolder = (g_activeTab == 0) ? g_currentFolder : L"";
    if (!parentFolder.empty() && !FolderExists(parentFolder))
        parentFolder.clear();

    std::wstring destLabel = parentFolder.empty() ? L"the vault root"
                                                  : (L"\"" + parentFolder + L"\"");
    std::wstring browseTitle = L"Select a folder to upload into " + destLabel;

    BROWSEINFOW bi = {};
    bi.hwndOwner = hwnd;
    bi.lpszTitle = browseTitle.c_str();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl)
        return;

    wchar_t folderPath[MAX_PATH] = {};
    bool gotPath = SHGetPathFromIDListW(pidl, folderPath) != FALSE;
    ILFree(pidl);
    if (!gotPath || folderPath[0] == L'\0')
        return;

    std::wstring root = folderPath;
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();

    size_t slash = root.find_last_of(L"\\/");
    std::wstring folderName = (slash == std::wstring::npos) ? root : root.substr(slash + 1);
    if (folderName.empty())
        folderName = L"Uploaded Folder";

    WIN32_FILE_ATTRIBUTE_DATA rootFad = {};
    uint64_t rootCreated = 0, rootModified = 0;
    if (GetFileAttributesExW(root.c_str(), GetFileExInfoStandard, &rootFad))
    {
        rootCreated = FileTimeToUint64(rootFad.ftCreationTime);
        rootModified = FileTimeToUint64(rootFad.ftLastWriteTime);
    }

    std::vector<std::pair<std::wstring, std::wstring>> files;
    std::vector<FolderUploadInfo> subfolderInfos;
    CollectFilesRecursive(root, L"", files, &subfolderInfos);

    if (files.empty())
    {
        ShowInfo(hwnd, L"The selected folder contains no files.");
        return;
    }

    std::vector<UploadItem> items;
    items.reserve(files.size());
    for (const auto& f : files)
    {
        UploadItem item;
        item.path = f.first;
        std::wstring rel = f.second.empty() ? folderName : (folderName + L"\\" + f.second);
        item.category = parentFolder.empty() ? rel : (parentFolder + L"\\" + rel);
        items.push_back(std::move(item));
    }

    std::wstring lastError;
    std::wstring targetRootFolder = parentFolder.empty() ? folderName : (parentFolder + L"\\" + folderName);
    SetFolderTimestamp(targetRootFolder, rootCreated, rootModified);
    for (const auto& sf : subfolderInfos)
    {
        std::wstring fullSub = targetRootFolder + L"\\" + sf.relPath;
        SetFolderTimestamp(fullSub, sf.createdAt, sf.modifiedAt);
    }
    int added = UploadFiles(hwnd, items, lastError);

    if (added > 0)
    {
        if (g_activeTab != 0)
            SelectTab(0);
        g_currentFolder = targetRootFolder;
        RefreshFolderCombo();
        RefreshList();
        UpdateStatus();
    }
    if (!lastError.empty())
        ShowError(hwnd, lastError);
}

//
//  TABBED LAYOUT
//

void LayoutMainWindow(int w, int h)
{
    if (!g_hMainWnd) return;

    // IsWindowVisible() is false while the frame itself is still hidden, so the
    // WS_VISIBLE style bit is the reliable signal during WM_CREATE.
    auto shown = [](HWND h2)
    {
        return h2 && (GetWindowLongPtrW(h2, GWL_STYLE) & WS_VISIBLE);
    };

    int statusHeight = 0;
    if (g_hStatus)
    {
        RECT rc;
        GetWindowRect(g_hStatus, &rc);
        statusHeight = rc.bottom - rc.top;
    }

    int y = 0;
    if (g_hTabCtrl)
    {
        MoveWindow(g_hTabCtrl, 0, 0, w, g_tabHeight, TRUE);
        y = g_tabHeight + 4;
    }

    if (shown(g_hFolderCombo))
    {
        MoveWindow(g_hFolderCombo, 8, y, 240, 200, TRUE);
        if (shown(g_hClearSearchBtn))
        {
            const int btnW = 110;
            int btnX = w - btnW - 8;
            if (btnX < 256) btnX = 256;
            MoveWindow(g_hClearSearchBtn, btnX, y, btnW, 24, TRUE);
            if (shown(g_hSearchLabel))
            {
                int lblX = 256;
                int lblW = btnX - lblX - 8;
                if (lblW < 0) lblW = 0;
                MoveWindow(g_hSearchLabel, lblX, y + 2, lblW, 20, TRUE);
            }
        }
        y += 24 + 6;
    }

    if (shown(g_hUpButton) || shown(g_hFolderPath))
    {
        if (g_hUpButton)
            MoveWindow(g_hUpButton, 8, y, 32, 24, TRUE);
        if (g_hFolderPath)
            MoveWindow(g_hFolderPath, 46, y + 4, w - 54, 20, TRUE);
        y += 24 + 6;
    }
    else if (shown(g_hClearSearchBtn) && !shown(g_hFolderCombo))
    {
        const int btnW = 110;
        int btnX = w - btnW - 8;
        if (btnX < 16) btnX = 16;
        MoveWindow(g_hClearSearchBtn, btnX, y, btnW, 24, TRUE);
        if (shown(g_hSearchLabel))
        {
            int lblW = btnX - 16;
            if (lblW < 0) lblW = 0;
            MoveWindow(g_hSearchLabel, 8, y + 2, lblW, 20, TRUE);
        }
        y += 24 + 6;
    }

    if (g_hListCtrl)
    {
        int listH = h - statusHeight - y;
        if (listH < 0) listH = 0;
        MoveWindow(g_hListCtrl, 0, y, w, listH, TRUE);
    }
}

// Add/Edit Entry only make sense for password and note entries, so the Entries
// menu is rebuilt for the active tab: the Files tab has no Add/Edit Entry at
// all, and the Notes tab labels them as notes.
static void UpdateEntryMenu()
{
    HMENU menu = g_hMainWnd ? GetMenu(g_hMainWnd) : nullptr;
    if (!menu) return;

    HMENU entries = GetSubMenu(menu, 1);
    if (!entries) return;

    while (GetMenuItemCount(entries) > 0)
        DeleteMenu(entries, 0, MF_BYPOSITION);

    int itemCount = g_hListCtrl ? ListView_GetItemCount(g_hListCtrl) : 0;
    UINT selectedCount = g_hListCtrl ? ListView_GetSelectedCount(g_hListCtrl) : 0;

    if (g_activeTab != 0)
    {
        if (g_vaultOpen)
        {
            const wchar_t* addLabel = L"&Add Password";
            const wchar_t* editLabel = L"&Edit Password";
            std::wstring deleteLabel = L"&Delete Password";
            if (g_activeTab == 2)
            {
                addLabel = L"&Add Note";
                editLabel = L"&Edit Note";
                deleteLabel = (selectedCount > 1)
                    ? (L"&Delete " + std::to_wstring(selectedCount) + L" Notes")
                    : L"&Delete Note";
            }
            else if (g_activeTab == 3)
            {
                addLabel = L"&Add Credit Card";
                editLabel = L"&Edit Credit Card";
                deleteLabel = (selectedCount > 1)
                    ? (L"&Delete " + std::to_wstring(selectedCount) + L" Credit Cards")
                    : L"&Delete Credit Card";
            }
            else if (selectedCount > 1)
            {
                deleteLabel = L"&Delete " + std::to_wstring(selectedCount) + L" Passwords";
            }
            AppendMenuW(entries, MF_STRING, IDM_ADD_ENTRY, addLabel);
            AppendMenuW(entries, MF_STRING, IDM_EDIT_ENTRY, editLabel);
            if (selectedCount > 1)
                EnableMenuItem(entries, IDM_EDIT_ENTRY, MF_BYCOMMAND | MF_GRAYED);
            AppendMenuW(entries, MF_STRING, IDM_DELETE_ENTRY, deleteLabel.c_str());
            AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(entries, MF_STRING, IDM_SELECT_ALL, L"Select &All\tCtrl+A");
            if (itemCount <= 0)
                EnableMenuItem(entries, IDM_SELECT_ALL, MF_BYCOMMAND | MF_GRAYED);
            AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        }
        AppendMenuW(entries, MF_STRING, IDM_SEARCH, L"&Search\tCtrl+F");
        AppendMenuW(entries, MF_STRING, IDM_CLEAR_SEARCH, L"&Clear Search\tEsc");
        if (!g_vaultOpen || g_searchQuery.empty())
            EnableMenuItem(entries, IDM_CLEAR_SEARCH, MF_BYCOMMAND | MF_GRAYED);
        AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(entries, MF_STRING, IDM_MANAGE_CATEGORIES, L"Manage &Categories");
    }
    else
    {
        AppendMenuW(entries, MF_STRING, IDM_UPLOAD_FILE, L"&Upload File");
        AppendMenuW(entries, MF_STRING, IDM_ADD_FOLDER, L"&Upload Folder");
        AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(entries, MF_STRING, IDM_COPY_FILE, L"&Copy");
        AppendMenuW(entries, MF_STRING, IDM_CUT_FILE, L"Cu&t");
        AppendMenuW(entries, MF_STRING, IDM_PASTE_FILE, L"&Paste");
        AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(entries, MF_STRING, IDM_EXPORT_FILE, L"&Export");
        AppendMenuW(entries, MF_STRING, IDM_DELETE_FILE, L"&Delete");
        AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(entries, MF_STRING, IDM_SELECT_ALL, L"Select &All\tCtrl+A");
        if (!g_vaultOpen || itemCount <= 0)
            EnableMenuItem(entries, IDM_SELECT_ALL, MF_BYCOMMAND | MF_GRAYED);
        AppendMenuW(entries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(entries, MF_STRING, IDM_SEARCH, L"&Search\tCtrl+F");
        AppendMenuW(entries, MF_STRING, IDM_CLEAR_SEARCH, L"&Clear Search\tEsc");
        if (!g_vaultOpen || g_searchQuery.empty())
            EnableMenuItem(entries, IDM_CLEAR_SEARCH, MF_BYCOMMAND | MF_GRAYED);
    }

    HMENU tools = GetSubMenu(menu, 2);
    if (tools)
    {
        UINT state = MF_BYCOMMAND | (g_vaultOpen ? MF_ENABLED : MF_GRAYED);
        EnableMenuItem(tools, IDM_CHANGE_MASTER_PASSWORD, state);
        EnableMenuItem(tools, IDM_IMPORT_CSV_PASSWORDS, state);
        EnableMenuItem(tools, IDM_IMPORT_CSV_NOTES, state);
        EnableMenuItem(tools, IDM_IMPORT_CSV_CARDS, state);
        EnableMenuItem(tools, IDM_EXPORT_CSV_PASSWORDS, state);
        EnableMenuItem(tools, IDM_EXPORT_CSV_NOTES, state);
        EnableMenuItem(tools, IDM_EXPORT_CSV_CARDS, state);
        EnableMenuItem(tools, IDM_EXPORT_KDBX_PASSWORDS, state);
        EnableMenuItem(tools, IDM_EXPORT_KDBX_NOTES, state);
        EnableMenuItem(tools, IDM_EXPORT_KDBX_CARDS, state);
        int toolsCount = GetMenuItemCount(tools);
        for (int i = 0; i < toolsCount; ++i)
        {
            HMENU sub = GetSubMenu(tools, i);
            if (sub && (sub == g_hImportCsvMenu || sub == g_hExportCsvMenu || sub == g_hExportKdbxMenu))
                EnableMenuItem(tools, (UINT)i, MF_BYPOSITION | (g_vaultOpen ? MF_ENABLED : MF_GRAYED));
        }
    }

    DrawMenuBar(g_hMainWnd);
}

void UpdateTabButtons()
{
    bool open = g_vaultOpen;
    bool files = (g_activeTab == 0);
    bool searching = open && !g_searchQuery.empty();

    if (g_hFolderCombo)
        ShowWindow(g_hFolderCombo, (open && !files) ? SW_SHOW : SW_HIDE);

    if (g_hUpButton)
        ShowWindow(g_hUpButton, (open && files && !searching) ? SW_SHOW : SW_HIDE);
    if (g_hFolderPath)
        ShowWindow(g_hFolderPath, (open && files && !searching) ? SW_SHOW : SW_HIDE);
    if (open && files && !searching)
        UpdateFolderBar();

    if (g_hSearchLabel)
    {
        if (searching)
        {
            std::wstring lbl = L"Search: \"" + g_searchQuery + L"\"";
            SetWindowTextW(g_hSearchLabel, lbl.c_str());
        }
        ShowWindow(g_hSearchLabel, searching ? SW_SHOW : SW_HIDE);
    }
    if (g_hClearSearchBtn)
        ShowWindow(g_hClearSearchBtn, searching ? SW_SHOW : SW_HIDE);

    UpdateEntryMenu();

    if (g_hMainWnd)
    {
        RECT rc;
        GetClientRect(g_hMainWnd, &rc);
        LayoutMainWindow(rc.right - rc.left, rc.bottom - rc.top);
    }
}

void SelectTab(int tab)
{
    if (tab < 0 || tab > 3) tab = 0;
    g_activeTab = tab;
    if (g_hTabCtrl)
        SendMessageW(g_hTabCtrl, TCM_SETCURSEL, (WPARAM)tab, 0);
    g_selectedEntry = -1;
    g_sortColumn = -1;
    g_sortAscending = true;
    g_searchQuery.clear();
    if (tab == 0)
        g_currentFolder.clear();
    g_folderFilterIndex = 0;
    RefreshFolderCombo();
    SetListColumns();
    RefreshList();
    UpdateTabButtons();
    UpdateStatus();
}

//
//  ENTRY ACTIONS (tab aware)
//

void AddEntryForActiveTab(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    if (g_activeTab == 0)
    {
        ShowInfo(hwnd, L"Files are added with Upload File.");
        return;
    }
    int defaultType = (g_activeTab == 2) ? 1 : ((g_activeTab == 3) ? 3 : 0);
    if (EditEntryDialog(hwnd, -1, defaultType))
    {
        if (!SaveVaultWithProgress(hwnd, L"Saving"))
            ShowError(hwnd, L"Failed to save vault. Changes not persisted.");
        RefreshFolderCombo();
        RefreshList();
        UpdateStatus();
    }
}

void EditSelectedEntry(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    if (g_activeTab == 0)
    {
        ShowInfo(hwnd, L"Files are opened by double-clicking.");
        return;
    }
    std::vector<int> selectedIndices;
    GetSelectedEntryIndices(selectedIndices);
    if (selectedIndices.size() > 1)
    {
        ShowInfo(hwnd, L"Select a single entry to edit.");
        return;
    }
    int sel = selectedIndices.empty() ? -1 : selectedIndices[0];
    if (sel < 0)
    {
        ShowInfo(hwnd, L"Select an entry to edit.");
        return;
    }
    if (EditEntryDialog(hwnd, sel))
    {
        if (!SaveVaultWithProgress(hwnd, L"Saving"))
            ShowError(hwnd, L"Failed to save vault. Changes not persisted.");
        RefreshFolderCombo();
        RefreshList();
        UpdateStatus();
    }
}

void ViewSelectedEntry(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    if (g_activeTab == 0)
    {
        ShowInfo(hwnd, L"Files are opened by double-clicking.");
        return;
    }
    int sel = GetSelectedEntry();
    if (sel < 0 || sel >= (int)g_vault.entries.size())
    {
        ShowInfo(hwnd, g_activeTab == 2 ? L"Select a note to view."
                      : (g_activeTab == 3 ? L"Select a credit card to view." : L"Select a password to view."));
        return;
    }
    const VaultEntry& e = g_vault.entries[sel];
    if (!EntryVisibleOnActiveTab(e))
    {
        ShowInfo(hwnd, g_activeTab == 2 ? L"Select a note to view."
                      : (g_activeTab == 3 ? L"Select a credit card to view." : L"Select a password to view."));
        return;
    }

    if (g_activeTab == 2)
    {
        ShowNoteViewer(hwnd, e);
        return;
    }
    if (g_activeTab == 3)
    {
        ShowCreditCardViewer(hwnd, e);
        return;
    }
    ShowPasswordViewer(hwnd, e);
}

// Deletes a folder and everything inside it: all file entries whose category
// is the folder or one of its subfolders, plus the matching folder/category
// registrations.
static void DeleteFolder(HWND hwnd, const std::wstring& folder)
{
    auto inFolder = [&folder](const std::wstring& category)
    {
        if (category == folder) return true;
        return category.size() > folder.size() &&
               category.compare(0, folder.size(), folder) == 0 &&
               category[folder.size()] == L'\\';
    };

    int count = 0;
    for (const auto& e : g_vault.entries)
    {
        if (e.type == 2 && inFolder(e.category))
            ++count;
    }

    std::wstring msg = L"Delete folder \"" + folder + L"\"";
    if (count > 0)
        msg += L" and its " + std::to_wstring(count) + (count == 1 ? L" file" : L" files");
    msg += L"?\n\nThis cannot be undone.";
    if (MessageBoxW(hwnd, msg.c_str(), L"Delete", MB_OKCANCEL | MB_ICONWARNING) != IDOK)
        return;

    for (size_t i = g_vault.entries.size(); i-- > 0; )
    {
        auto& e = g_vault.entries[i];
        if (e.type != 2 || !inFolder(e.category)) continue;
        SecureZeroMemory(e.fileData.data(), e.fileData.size());
        e.fileStorage.reset();
        g_vault.entries.erase(g_vault.entries.begin() + i);
    }
    for (size_t i = g_vault.folders.size(); i-- > 0; )
    {
        if (inFolder(g_vault.folders[i]))
            g_vault.folders.erase(g_vault.folders.begin() + i);
    }
    RemoveFolderTimestampsIn(folder);

    // Deleting a large attachment rewrites the whole vault, so show progress.
    ProgressDialog pd;
    bool showProgress = GetVaultSaveWork(g_vault) >= 1024ull * 1024;
    if (showProgress)
        OpenProgressDialog(pd, hwnd, L"Deleting");

    struct DeleteCtx { ProgressDialog* pd; } dctx = { &pd };
    VaultProgressFn deleteProgress = [](void* ctx, uint64_t done, uint64_t total)
    {
        auto* c = (DeleteCtx*)ctx;
        if (!c->pd) return;
        UpdateProgressDialog(*c->pd, done, total);
    };

    bool saved = SaveVault(g_vaultPath, g_vault,
                           showProgress ? deleteProgress : nullptr, &dctx);
    CloseProgressDialog(pd);
    if (!saved)
        ShowError(hwnd, L"Failed to save vault after deletion.");

    if (inFolder(g_currentFolder))
        g_currentFolder = ParentFolder(folder);
    g_selectedEntry = -1;
    RefreshFolderCombo();
    RefreshList();
    UpdateStatus();
}

static bool CategoryInFolder(const std::wstring& category, const std::wstring& folder)
{
    if (category == folder) return true;
    return category.size() > folder.size() &&
           category.compare(0, folder.size(), folder) == 0 &&
           category[folder.size()] == L'\\';
}

void DeleteSelectedEntry(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }

    auto saveAfterDelete = [hwnd]() {
        ProgressDialog pd;
        bool showProgress = GetVaultSaveWork(g_vault) >= 1024ull * 1024;
        if (showProgress)
            OpenProgressDialog(pd, hwnd, L"Deleting");

        struct DeleteCtx { ProgressDialog* pd; } dctx = { &pd };
        VaultProgressFn deleteProgress = [](void* ctx, uint64_t done, uint64_t total)
        {
            auto* c = (DeleteCtx*)ctx;
            if (!c->pd) return;
            UpdateProgressDialog(*c->pd, done, total);
        };

        bool saved = SaveVault(g_vaultPath, g_vault,
                               showProgress ? deleteProgress : nullptr, &dctx);
        CloseProgressDialog(pd);
        if (!saved)
            ShowError(hwnd, L"Failed to save vault after deletion.");
    };

    // Files tab: selected rows may include folder rows, file rows, or both.
    if (g_activeTab == 0 && g_hListCtrl)
    {
        std::vector<std::wstring> folders;
        std::vector<int> fileIndices;
        GetSelectedFileRows(folders, fileIndices);
        if (folders.empty() && fileIndices.empty())
        {
            ShowInfo(hwnd, L"Select a file or folder to delete.");
            return;
        }
        if (folders.size() == 1 && fileIndices.empty())
        {
            DeleteFolder(hwnd, folders[0]);
            return;
        }
        if (folders.empty() && fileIndices.size() == 1)
        {
            int sel = fileIndices[0];
            if (MessageBoxW(hwnd, L"Delete this file? This cannot be undone.", L"Delete",
                            MB_OKCANCEL | MB_ICONWARNING) != IDOK)
                return;
            if (!g_vault.entries[sel].fileData.empty())
                SecureZeroMemory(g_vault.entries[sel].fileData.data(), g_vault.entries[sel].fileData.size());
            g_vault.entries[sel].fileStorage.reset();
            g_vault.entries.erase(g_vault.entries.begin() + sel);
            saveAfterDelete();
            g_selectedEntry = -1;
            RefreshList();
            UpdateStatus();
            return;
        }

        auto inAnySelectedFolder = [&folders](const std::wstring& category) {
            for (const auto& f : folders)
            {
                if (CategoryInFolder(category, f))
                    return true;
            }
            return false;
        };

        std::vector<bool> toDelete(g_vault.entries.size(), false);
        for (int idx : fileIndices)
        {
            if (idx >= 0 && idx < (int)g_vault.entries.size())
                toDelete[idx] = true;
        }
        if (!folders.empty())
        {
            for (size_t i = 0; i < g_vault.entries.size(); ++i)
            {
                if (g_vault.entries[i].type == 2 && inAnySelectedFolder(g_vault.entries[i].category))
                    toDelete[i] = true;
            }
        }

        size_t totalFilesToDelete = 0;
        for (bool mark : toDelete)
            if (mark) ++totalFilesToDelete;

        std::wstring msg;
        if (!folders.empty() && !fileIndices.empty())
        {
            msg = L"Delete " + std::to_wstring(folders.size()) +
                  (folders.size() == 1 ? L" folder" : L" folders") +
                  L" and " + std::to_wstring(fileIndices.size()) +
                  (fileIndices.size() == 1 ? L" file" : L" files");
            if (totalFilesToDelete > fileIndices.size())
                msg += L" (" + std::to_wstring(totalFilesToDelete) + L" total files)";
            msg += L"?\n\nThis cannot be undone.";
        }
        else if (!folders.empty())
        {
            msg = L"Delete " + std::to_wstring(folders.size()) + L" folders";
            if (totalFilesToDelete > 0)
                msg += L" and their " + std::to_wstring(totalFilesToDelete) +
                       (totalFilesToDelete == 1 ? L" file" : L" files");
            msg += L"?\n\nThis cannot be undone.";
        }
        else
        {
            msg = L"Delete " + std::to_wstring(fileIndices.size()) + L" files? This cannot be undone.";
        }

        if (MessageBoxW(hwnd, msg.c_str(), L"Delete", MB_OKCANCEL | MB_ICONWARNING) != IDOK)
            return;

        for (size_t i = g_vault.entries.size(); i-- > 0; )
        {
            if (!toDelete[i]) continue;
            auto& e = g_vault.entries[i];
            if (!e.fileData.empty())
                SecureZeroMemory(e.fileData.data(), e.fileData.size());
            e.fileStorage.reset();
            g_vault.entries.erase(g_vault.entries.begin() + i);
        }
        if (!folders.empty())
        {
            for (size_t i = g_vault.folders.size(); i-- > 0; )
            {
                if (inAnySelectedFolder(g_vault.folders[i]))
                    g_vault.folders.erase(g_vault.folders.begin() + i);
            }
            for (const auto& f : folders)
                RemoveFolderTimestampsIn(f);
            while (!g_currentFolder.empty() && inAnySelectedFolder(g_currentFolder))
                g_currentFolder = ParentFolder(g_currentFolder);
        }

        saveAfterDelete();
        g_selectedEntry = -1;
        RefreshFolderCombo();
        RefreshList();
        UpdateStatus();
        return;
    }

    std::vector<int> indices;
    GetSelectedEntryIndices(indices);
    if (indices.empty())
    {
        ShowInfo(hwnd, g_activeTab == 0 ? L"Select a file or folder to delete."
                                        : (g_activeTab == 2 ? L"Select a note to delete."
                                                            : (g_activeTab == 3 ? L"Select a credit card to delete." : L"Select a password to delete.")));
        return;
    }

    std::wstring msg;
    if (indices.size() == 1)
    {
        msg = (g_activeTab == 0)
            ? L"Delete this file? This cannot be undone."
            : (g_activeTab == 2 ? L"Delete this note? This cannot be undone."
                                : (g_activeTab == 3 ? L"Delete this credit card? This cannot be undone."
                                                    : L"Delete this password? This cannot be undone."));
    }
    else
    {
        const wchar_t* plural = (g_activeTab == 2) ? L"notes"
                              : (g_activeTab == 3) ? L"credit cards"
                                                   : L"passwords";
        msg = L"Delete " + std::to_wstring(indices.size()) + L" " + plural + L"? This cannot be undone.";
    }
    if (MessageBoxW(hwnd, msg.c_str(), L"Delete", MB_OKCANCEL | MB_ICONWARNING) != IDOK)
        return;

    for (auto it = indices.rbegin(); it != indices.rend(); ++it)
    {
        auto& e = g_vault.entries[*it];
        if (!e.fileData.empty())
            SecureZeroMemory(e.fileData.data(), e.fileData.size());
        e.fileStorage.reset();
        g_vault.entries.erase(g_vault.entries.begin() + *it);
    }

    saveAfterDelete();
    g_selectedEntry = -1;
    RefreshList();
    UpdateStatus();
}

//
//  FILE CLIPBOARD (Copy / Cut / Paste)
//

static void ZeroClipboardEntries(std::vector<VaultEntry>& entries)
{
    for (auto& e : entries)
    {
        if (!e.fileData.empty())
            SecureZeroMemory(e.fileData.data(), e.fileData.size());
        e.fileData.clear();
        e.fileStorage.reset();
    }
}

void ClearFileClipboard()
{
    ZeroClipboardEntries(g_fileClipboard.entries);
    ZeroClipboardEntries(g_fileClipboard.folderEntries);
    g_fileClipboard = FileClipboard();
}

static void CopyOrCutSelected(HWND hwnd, bool cut)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    std::vector<std::wstring> folders;
    std::vector<int> fileIndices;
    GetSelectedFileRows(folders, fileIndices);
    if (folders.empty() && fileIndices.empty())
    {
        ShowInfo(hwnd, cut ? L"Select a file or folder to cut." : L"Select a file or folder to copy.");
        return;
    }

    ClearFileClipboard();
    g_fileClipboard.active = true;
    g_fileClipboard.isCut = cut;
    g_fileClipboard.sourceFolder = g_currentFolder;
    g_fileClipboard.folders = folders;

    std::unordered_set<int> includedEntries;
    for (const auto& folderPath : folders)
    {
        for (size_t i = 0; i < g_vault.entries.size(); ++i)
        {
            const auto& e = g_vault.entries[i];
            if (e.type == 2 && CategoryInFolder(e.category, folderPath) &&
                includedEntries.insert((int)i).second)
            {
                g_fileClipboard.folderEntries.push_back(e);
            }
        }
    }
    for (int idx : fileIndices)
    {
        if (idx >= 0 && idx < (int)g_vault.entries.size() &&
            includedEntries.insert(idx).second)
        {
            g_fileClipboard.entries.push_back(g_vault.entries[idx]);
        }
    }
}

void CopySelectedFileOrFolder(HWND hwnd)
{
    CopyOrCutSelected(hwnd, false);
}

void CutSelectedFileOrFolder(HWND hwnd)
{
    CopyOrCutSelected(hwnd, true);
}

void PasteFileClipboard(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    if (!g_fileClipboard.active ||
        (g_fileClipboard.entries.empty() && g_fileClipboard.folderEntries.empty() &&
         g_fileClipboard.folders.empty()))
    {
        ShowInfo(hwnd, L"Nothing to paste.");
        return;
    }

    const std::wstring dest = g_currentFolder;
    const bool cut = g_fileClipboard.isCut;

    for (const auto& f : g_fileClipboard.folders)
    {
        if (CategoryInFolder(dest, f))
        {
            ShowInfo(hwnd, L"Cannot paste a folder into itself.");
            return;
        }
    }

    std::vector<VaultEntry> newEntries;
    std::vector<std::wstring> newFolders;
    std::vector<FolderTimestamp> newFolderTimestamps;

    auto folderLeafName = [](const std::wstring& path) -> std::wstring {
        size_t pos = path.find_last_of(L'\\');
        return (pos != std::wstring::npos) ? path.substr(pos + 1) : path;
    };

    auto cleanupNewEntries = [&]()
    {
        for (auto& ne : newEntries)
        {
            WipeVaultEntryFields(ne);
            if (!ne.fileData.empty())
                SecureZeroMemory(ne.fileData.data(), ne.fileData.size());
            ne.fileData.clear();
            ne.fileData.shrink_to_fit();
            ne.fileStorage.reset();
        }
        newEntries.clear();
    };

    HCURSOR oldCursor = cut ? nullptr : SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    for (const auto& f : g_fileClipboard.folders)
    {
        std::wstring name = folderLeafName(f);
        std::wstring destFolder = dest.empty() ? name : (dest + L"\\" + name);
        newFolders.push_back(destFolder);
        uint64_t fc = 0, fm = 0;
        GetFolderTimestamps(f, fc, fm);
        if (fc != 0 || fm != 0)
            newFolderTimestamps.push_back({ destFolder, fc, fm });
        for (const auto& e : g_fileClipboard.folderEntries)
        {
            if (!CategoryInFolder(e.category, f)) continue;
            VaultEntry copy;
            if (!cut && e.hasAttachment)
            {
                if (!CloneAttachmentEntry(g_vault, e, copy))
                {
                    if (oldCursor) SetCursor(oldCursor);
                    cleanupNewEntries();
                    ShowError(hwnd, L"Failed to clone attachment for pasting. No changes were made.");
                    return;
                }
            }
            else
            {
                copy = e;
            }
            std::wstring rel = e.category.size() > f.size() ? e.category.substr(f.size() + 1) : L"";
            copy.category = rel.empty() ? destFolder : (destFolder + L"\\" + rel);
            newEntries.push_back(std::move(copy));
        }
        // Recreate the folder hierarchy (including empty subfolders) under the destination.
        for (const auto& sub : g_vault.folders)
        {
            if (!CategoryInFolder(sub, f) || sub == f) continue;
            std::wstring rel = sub.substr(f.size() + 1);
            std::wstring destSub = destFolder + L"\\" + rel;
            newFolders.push_back(destSub);
            uint64_t sc = 0, sm = 0;
            GetFolderTimestamps(sub, sc, sm);
            if (sc != 0 || sm != 0)
                newFolderTimestamps.push_back({ destSub, sc, sm });
        }
    }

    for (const auto& e : g_fileClipboard.entries)
    {
        VaultEntry copy;
        if (!cut && e.hasAttachment)
        {
            if (!CloneAttachmentEntry(g_vault, e, copy))
            {
                if (oldCursor) SetCursor(oldCursor);
                cleanupNewEntries();
                ShowError(hwnd, L"Failed to clone attachment for pasting. No changes were made.");
                return;
            }
        }
        else
        {
            copy = e;
        }
        copy.category = dest;
        newEntries.push_back(std::move(copy));
    }
    if (oldCursor) SetCursor(oldCursor);

    if (newEntries.empty() && newFolders.empty())
    {
        ShowInfo(hwnd, L"Nothing to paste.");
        return;
    }

    if (cut)
    {
        auto inAnyCutFolder = [](const std::wstring& category) {
            for (const auto& f : g_fileClipboard.folders)
            {
                if (CategoryInFolder(category, f))
                    return true;
            }
            return false;
        };

        std::vector<bool> matchedLoose(g_fileClipboard.entries.size(), false);
        for (size_t i = g_vault.entries.size(); i-- > 0; )
        {
            auto& e = g_vault.entries[i];
            if (e.type != 2) continue;
            bool match = !g_fileClipboard.folders.empty() && inAnyCutFolder(e.category);
            if (!match && !g_fileClipboard.entries.empty())
            {
                for (size_t j = 0; j < g_fileClipboard.entries.size(); ++j)
                {
                    if (matchedLoose[j]) continue;
                    const auto& c = g_fileClipboard.entries[j];
                    if (e.category == c.category && memcmp(e.fileId, c.fileId, 16) == 0)
                    {
                        matchedLoose[j] = true;
                        match = true;
                        break;
                    }
                }
            }
            if (!match) continue;
            if (!e.fileData.empty())
                SecureZeroMemory(e.fileData.data(), e.fileData.size());
            e.fileStorage.reset();
            g_vault.entries.erase(g_vault.entries.begin() + i);
        }
        if (!g_fileClipboard.folders.empty())
        {
            for (size_t i = g_vault.folders.size(); i-- > 0; )
            {
                if (inAnyCutFolder(g_vault.folders[i]))
                    g_vault.folders.erase(g_vault.folders.begin() + i);
            }
            for (const auto& f : g_fileClipboard.folders)
                RemoveFolderTimestampsIn(f);
        }
    }

    for (const auto& f : newFolders)
        EnsureCategoryRegistered(f, 2);
    for (const auto& ft : newFolderTimestamps)
        SetFolderTimestamp(ft.path, ft.createdAt, ft.modifiedAt);
    for (auto& e : newEntries)
    {
        EnsureCategoryRegistered(e.category, 2);
        g_vault.entries.push_back(std::move(e));
    }

    if (!SaveVaultWithProgress(hwnd, L"Saving"))
        ShowError(hwnd, L"Failed to save vault. Changes not persisted.");

    if (cut)
        ClearFileClipboard();

    g_selectedEntry = -1;
    RefreshFolderCombo();
    RefreshList();
    UpdateStatus();
}

//
//  FILE UPLOAD / VIEW
//

void UploadFileDialog(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }

    std::vector<wchar_t> buf(32768, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = (DWORD)buf.size();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn))
        return;

    // Multi-select returns "dir\0name1\0name2\0\0"; single select returns one full path.
    std::vector<std::wstring> paths;
    const wchar_t* p = buf.data();
    std::wstring first = p;
    p += first.size() + 1;
    if (*p == L'\0')
    {
        paths.push_back(first);
    }
    else
    {
        std::wstring dir = first;
        if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/')
            dir += L'\\';
        while (*p)
        {
            std::wstring name = p;
            paths.push_back(dir + name);
            p += name.size() + 1;
        }
    }

    int added = 0;
    std::wstring lastError;
    std::vector<UploadItem> items;
    items.reserve(paths.size());
    for (const auto& path : paths)
    {
        UploadItem item;
        item.path = path;
        item.category = (g_activeTab == 0) ? g_currentFolder : L"";
        items.push_back(std::move(item));
    }

    added = UploadFiles(hwnd, items, lastError);

    if (added > 0)
    {
        if (g_activeTab != 0)
            SelectTab(0);
        else
        {
            RefreshFolderCombo();
            RefreshList();
            UpdateStatus();
        }
    }
    if (!lastError.empty())
        ShowError(hwnd, lastError);
}

static bool LooksLikeText(const std::vector<uint8_t>& data)
{
    if (data.empty()) return true;
    size_t sample = data.size() < 4096 ? data.size() : 4096;
    size_t suspicious = 0;
    for (size_t i = 0; i < sample; ++i)
    {
        uint8_t c = data[i];
        if (c == 0) return false;
        if (c < 0x09 || (c > 0x0D && c < 0x20)) ++suspicious;
    }
    return suspicious * 20 < sample;
}

static std::wstring BytesToDisplayText(const std::vector<uint8_t>& data)
{
    if (data.empty()) return L"";
    int len = (int)data.size();
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int wlen = MultiByteToWideChar(cp, flags, (const char*)data.data(), len, nullptr, 0);
    if (wlen <= 0)
    {
        cp = CP_ACP;
        flags = 0;
        wlen = MultiByteToWideChar(cp, flags, (const char*)data.data(), len, nullptr, 0);
    }
    if (wlen <= 0) return L"";
    std::wstring out((size_t)wlen, L'\0');
    MultiByteToWideChar(cp, flags, (const char*)data.data(), len, &out[0], wlen);
    return out;
}

// Shows decrypted text in a read-only modal window.
static void ShowTextViewer(HWND owner, const std::wstring& title, const std::wstring& text)
{
    HWND dlg = CreateModalDialog(owner, title.c_str(), 720, 560, nullptr);
    if (!dlg) return;

    HWND ed = CreateControl(dlg, L"EDIT", text.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_HSCROLL |
        ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
        10, 10, 690, 470, (HMENU)IDC_VIEW_TEXT);
    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
        300, 490, 110, 32, (HMENU)IDOK);

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            ScrubAndClearEditControl(ed);
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;
        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
        {
            ScrubAndClearEditControl(ed);
            DestroyWindow(d);
        }
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(ed);
    RunModalDialog(dlg, owner);
}

// Shows a password entry in a read-only modal window. Username and password
// have Copy buttons, and the URL opens in the default browser when clicked.
static void ShowPasswordViewer(HWND owner, const VaultEntry& e)
{
    std::wstring title = e.title.empty() ? L"View Password" : e.title;
    HWND dlg = CreateModalDialog(owner, title.c_str(), 620, 440, nullptr);
    if (!dlg) return;

    std::wstring username = e.username;
    std::wstring password = e.password;
    WipeOnExit wipeUsername(username);
    WipeOnExit wipePassword(password);
    const wchar_t* maskedPlaceholder = password.empty() ? L"" : L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
    bool passwordRevealed = false;

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    CreateControl(dlg, L"EDIT", e.title.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Username:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edUser = CreateControl(dlg, L"EDIT", username.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 400, 24, (HMENU)IDC_ENTRY_USERNAME);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_ENTRY_COPY_USER);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Password:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edPass = CreateControl(dlg, L"EDIT", maskedPlaceholder,
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL | ES_PASSWORD, 100, y, 300, 24, (HMENU)IDC_ENTRY_PASSWORD);
    HWND btnShow = CreateControl(dlg, L"BUTTON", L"Show", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 410, y, 90, 24, (HMENU)IDC_ENTRY_SHOW_PASS);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_ENTRY_COPY_PASS);
    y += 40;

    CreateControl(dlg, L"STATIC", L"URL:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edUrl = CreateLinkEdit(dlg, e.url, WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL,
        100, y, 500, 24, IDC_ENTRY_URL, !e.url.empty());
    if (edUrl)
        SendMessageW(edUrl, EM_SETREADONLY, TRUE, 0);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Notes:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edNotes = CreateLinkEdit(dlg, e.note,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        100, y, 500, 80, IDC_ENTRY_NOTES, false);
    if (edNotes)
        SendMessageW(edNotes, EM_SETREADONLY, TRUE, 0);
    y += 100;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    CreateControl(dlg, L"EDIT", e.category.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_CATEGORY);
    y += 40;

    std::wstring lastUpdatedText = FormatVaultTimestamp(e.modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 85, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 255, y, 110, 32, (HMENU)IDOK);

    auto clearViewer = [&]()
    {
        ScrubAndClearEditControl(edUser);
        ScrubAndClearEditControl(edPass);
        if (edUrl) ScrubAndClearEditControl(edUrl);
        ScrubAndClearEditControl(edNotes);
        passwordRevealed = false;
    };

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        if (msg == WM_CLOSE)
        {
            clearViewer();
            DestroyWindow(d);
            return;
        }
        if (msg == WM_NOTIFY)
        {
            HandleLinkNotify(lParam);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
        {
            clearViewer();
            DestroyWindow(d);
            return;
        }
        if (id == IDC_ENTRY_SHOW_PASS)
        {
            if (passwordRevealed)
            {
                ScrubAndClearEditControl(edPass);
                SendMessageW(edPass, EM_SETPASSWORDCHAR, (WPARAM)L'\u2022', 0);
                SetWindowTextW(edPass, maskedPlaceholder);
                SetWindowTextW(btnShow, L"Show");
                passwordRevealed = false;
            }
            else if (!password.empty())
            {
                SendMessageW(edPass, EM_SETPASSWORDCHAR, 0, 0);
                SetWindowTextW(edPass, password.c_str());
                SetWindowTextW(btnShow, L"Hide");
                passwordRevealed = true;
            }
            InvalidateRect(edPass, nullptr, TRUE);
            return;
        }
        if (id == IDC_ENTRY_COPY_USER)
        {
            if (username.empty())
            {
                MessageBoxW(d, L"There is no username to copy.", L"View Password", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, username))
                MessageBoxW(d, L"Username copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Password", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy username to clipboard safely. Please try again.",
                            L"View Password", MB_OK | MB_ICONERROR);
            return;
        }
        if (id == IDC_ENTRY_COPY_PASS)
        {
            if (password.empty())
            {
                MessageBoxW(d, L"There is no password to copy.", L"View Password", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, password))
                MessageBoxW(d, L"Password copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Password", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy password to clipboard safely. Please try again.",
                            L"View Password", MB_OK | MB_ICONERROR);
            return;
        }
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edUser);
    RunModalDialog(dlg, owner);
}

// Shows a note entry in a read-only modal window. The note body has a Copy
// button and any URLs it contains open in the default browser when clicked.
static void ShowNoteViewer(HWND owner, const VaultEntry& e)
{
    std::wstring title = e.title.empty() ? L"View Note" : e.title;
    HWND dlg = CreateModalDialog(owner, title.c_str(), 620, 440, nullptr);
    if (!dlg) return;

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    CreateControl(dlg, L"EDIT", e.title.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Notes:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    HWND edNotes = CreateLinkEdit(dlg, e.note,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        100, y, 400, 200, IDC_ENTRY_NOTES, false);
    if (edNotes)
        SendMessageW(edNotes, EM_SETREADONLY, TRUE, 0);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_ENTRY_COPY_NOTE);
    y += 220;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 80, 20, NULL);
    CreateControl(dlg, L"EDIT", e.category.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_CATEGORY);
    y += 40;

    std::wstring lastUpdatedText = FormatVaultTimestamp(e.modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 85, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 100, y, 500, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 255, y, 110, 32, (HMENU)IDOK);

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        if (msg == WM_CLOSE)
        {
            if (edNotes) ScrubAndClearEditControl(edNotes);
            DestroyWindow(d);
            return;
        }
        if (msg == WM_NOTIFY)
        {
            HandleLinkNotify(lParam);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
        {
            if (edNotes) ScrubAndClearEditControl(edNotes);
            DestroyWindow(d);
            return;
        }
        if (id == IDC_ENTRY_COPY_NOTE)
        {
            std::wstring n = GetControlText(edNotes);
            WipeOnExit wipeN(n);
            if (n.empty())
            {
                MessageBoxW(d, L"There is no note to copy.", L"View Note", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, n))
                MessageBoxW(d, L"Note copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Note", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy note to clipboard safely. Please try again.",
                            L"View Note", MB_OK | MB_ICONERROR);
            return;
        }
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edNotes);
    RunModalDialog(dlg, owner);
}

// Shows a credit card entry in a read-only modal window. Plaintext card data
// is never placed in the edit controls: only masked placeholders are shown,
// and the Copy buttons copy directly from the vault entry.
static void ShowCreditCardViewer(HWND owner, const VaultEntry& e)
{
    std::wstring title = e.title.empty() ? L"View Credit Card" : e.title;
    HWND dlg = CreateModalDialog(owner, title.c_str(), 620, 440, nullptr);
    if (!dlg) return;

    std::wstring cardNumber = e.cardNumber;
    std::wstring cardholderName = e.cardholderName;
    std::wstring cardExpiration = e.cardExpiration;
    std::wstring cardCvv = e.cardCvv;
    WipeOnExit wipeNumber(cardNumber);
    WipeOnExit wipeHolder(cardholderName);
    WipeOnExit wipeExp(cardExpiration);
    WipeOnExit wipeCvv(cardCvv);

    int y = 15;

    CreateControl(dlg, L"STATIC", L"Title:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", e.title.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_ENTRY_TITLE);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Card Number:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    HWND edNumber = CreateControl(dlg, L"EDIT", MaskCardNumber(cardNumber).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 370, 24, (HMENU)IDC_CARD_NUMBER);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_CARD_COPY_NUMBER);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Cardholder Name:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", MaskCardholderName(cardholderName).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 370, 24, (HMENU)IDC_CARD_HOLDER);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_CARD_COPY_HOLDER);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Expiration (MM/YY):", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", MaskCardExpiration(cardExpiration).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL | ES_PASSWORD, 130, y, 120, 24, (HMENU)IDC_CARD_EXPIRATION);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_CARD_COPY_EXP);
    y += 40;

    CreateControl(dlg, L"STATIC", L"CVV:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", MaskCardCvv(cardCvv).c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL | ES_PASSWORD, 130, y, 120, 24, (HMENU)IDC_CARD_CVV);
    CreateControl(dlg, L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, y, 90, 24, (HMENU)IDC_CARD_COPY_CVV);
    y += 40;

    CreateControl(dlg, L"STATIC", L"Category:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", e.category.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_ENTRY_CATEGORY);
    y += 40;

    std::wstring lastUpdatedText = FormatVaultTimestamp(e.modifiedAt);
    CreateControl(dlg, L"STATIC", L"Last Updated:", WS_CHILD | WS_VISIBLE, 15, y, 110, 20, NULL);
    CreateControl(dlg, L"EDIT", lastUpdatedText.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL, 130, y, 470, 24, (HMENU)IDC_ENTRY_LAST_UPDATED);
    y += 40;

    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 255, y, 110, 32, (HMENU)IDOK);

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
        {
            DestroyWindow(d);
            return;
        }
        if (id == IDC_CARD_COPY_NUMBER)
        {
            if (cardNumber.empty())
            {
                MessageBoxW(d, L"There is no card number to copy.", L"View Credit Card", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, cardNumber))
                MessageBoxW(d, L"Card number copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Credit Card", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy card number to clipboard safely. Please try again.",
                            L"View Credit Card", MB_OK | MB_ICONERROR);
            return;
        }
        if (id == IDC_CARD_COPY_HOLDER)
        {
            if (cardholderName.empty())
            {
                MessageBoxW(d, L"There is no cardholder name to copy.", L"View Credit Card", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, cardholderName))
                MessageBoxW(d, L"Cardholder name copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Credit Card", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy cardholder name to clipboard safely. Please try again.",
                            L"View Credit Card", MB_OK | MB_ICONERROR);
            return;
        }
        if (id == IDC_CARD_COPY_EXP)
        {
            if (cardExpiration.empty())
            {
                MessageBoxW(d, L"There is no expiration date to copy.", L"View Credit Card", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, cardExpiration))
                MessageBoxW(d, L"Expiration copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Credit Card", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy expiration to clipboard safely. Please try again.",
                            L"View Credit Card", MB_OK | MB_ICONERROR);
            return;
        }
        if (id == IDC_CARD_COPY_CVV)
        {
            if (cardCvv.empty())
            {
                MessageBoxW(d, L"There is no CVV to copy.", L"View Credit Card", MB_OK | MB_ICONWARNING);
                return;
            }
            if (CopyToClipboard(owner, cardCvv))
                MessageBoxW(d, L"CVV copied to clipboard.\nIt will be cleared after the configured timeout.",
                            L"View Credit Card", MB_OK | MB_ICONINFORMATION);
            else
                MessageBoxW(d, L"Could not copy CVV to clipboard safely. Please try again.",
                            L"View Credit Card", MB_OK | MB_ICONERROR);
            return;
        }
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edNumber);
    RunModalDialog(dlg, owner);
}

static bool HasImageExtension(const std::wstring& name)
{
    size_t dot = name.find_last_of(L'.');
    if (dot == std::wstring::npos) return false;
    std::wstring ext = name.substr(dot + 1);
    for (auto& c : ext) c = (wchar_t)towlower(c);
    // Restrict in-app GDI+ parsing to common raster formats; avoid complex or
    // legacy vector/metafile decoders (WMF/EMF/TIFF/ICO).
    return ext == L"png" || ext == L"jpg" || ext == L"jpeg" || ext == L"bmp" ||
           ext == L"gif";
}

// Shows decrypted image data in a modal window, scaled to fit. Returns false
// if the data could not be decoded as an image.
static bool ShowImageViewer(HWND owner, const std::wstring& title,
                            const std::vector<uint8_t>& data)
{
    if (data.empty() || data.size() > 0x7FFFFFFF)
        return false;

    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, data.size());
    if (!mem) return false;
    struct HGlobalScrubGuard
    {
        HGLOBAL h;
        explicit HGlobalScrubGuard(HGLOBAL handle) : h(handle) {}
        ~HGlobalScrubGuard()
        {
            if (h)
            {
                void* p = GlobalLock(h);
                if (p)
                {
                    SecureZeroMemory(p, GlobalSize(h));
                    GlobalUnlock(h);
                }
                GlobalFree(h);
            }
        }
    } memGuard(mem);

    void* p = GlobalLock(mem);
    if (!p) return false;
    memcpy(p, data.data(), data.size());
    GlobalUnlock(mem);

    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(mem, FALSE, &stream)) || !stream)
        return false;

    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR token = 0;
    if (Gdiplus::GdiplusStartup(&token, &gsi, nullptr) != Gdiplus::Ok)
    {
        stream->Release();
        return false;
    }

    Gdiplus::Bitmap* bmp = Gdiplus::Bitmap::FromStream(stream, FALSE);
    bool ok = bmp && bmp->GetLastStatus() == Gdiplus::Ok &&
              bmp->GetWidth() > 0 && bmp->GetHeight() > 0;
    if (!ok)
    {
        delete bmp;
        stream->Release();
        Gdiplus::GdiplusShutdown(token);
        return false;
    }

    HWND dlg = CreateModalDialog(owner, title.c_str(), 800, 600, nullptr);
    if (!dlg)
    {
        delete bmp;
        stream->Release();
        Gdiplus::GdiplusShutdown(token);
        return false;
    }

    CreateControl(dlg, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
        345, 550, 110, 32, (HMENU)IDOK);

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg == WM_PAINT)
        {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(d, &ps);
            RECT rc;
            GetClientRect(d, &rc);
            RECT view = { 10, 10, rc.right - 10, rc.bottom - 60 };
            FillRect(hdc, &rc, (HBRUSH)(COLOR_BTNFACE + 1));

            Gdiplus::Graphics g(hdc);
            g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
            int iw = (int)bmp->GetWidth();
            int ih = (int)bmp->GetHeight();
            int vw = view.right - view.left;
            int vh = view.bottom - view.top;
            double scale = 1.0;
            if (iw > vw || ih > vh)
            {
                double sx = (double)vw / iw;
                double sy = (double)vh / ih;
                scale = (sx < sy) ? sx : sy;
            }
            int dw = (int)(iw * scale);
            int dh = (int)(ih * scale);
            int dx = view.left + (vw - dw) / 2;
            int dy = view.top + (vh - dh) / 2;
            g.DrawImage(bmp, dx, dy, dw, dh);
            EndPaint(d, &ps);
            return;
        }
        if (msg != WM_COMMAND)
            return;
        int id = LOWORD(wParam);
        if (id == IDOK || id == IDCANCEL)
            DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetPropW(dlg, kDialogPaintProp, (HANDLE)1);
    RunModalDialog(dlg, owner);

    delete bmp;
    stream->Release();
    Gdiplus::GdiplusShutdown(token);
    return true;
}

// Asks the user for a destination path, pre-filled with the attachment name.
static bool PromptSavePath(HWND owner, const std::wstring& suggestedName, std::wstring& savedPath)
{
    std::vector<wchar_t> buf(32768, L'\0');
    std::wstring name = suggestedName;
    size_t slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos)
        name = name.substr(slash + 1);
    if (name.empty()) name = L"file.bin";
    wcsncpy_s(buf.data(), buf.size(), name.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = (DWORD)buf.size();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn))
        return false;

    savedPath = buf.data();
    return true;
}

// Writes decrypted bytes to a user chosen path safely (blocks reparse points
// and directories, uses atomic temp write with protected current-user DACL).
static bool SaveDecryptedFile(HWND owner, const std::wstring& suggestedName,
                              const std::vector<uint8_t>& data, std::wstring& savedPath)
{
    if (!PromptSavePath(owner, suggestedName, savedPath))
        return false;

    std::wstring err;
    if (!WritePrivateFileAtomic(savedPath, data.data(), data.size(), &err))
    {
        ShowError(owner, err.empty() ? L"Failed to write the file." : err);
        return false;
    }
    return true;
}

// Builds a protected DACL granting full access only to the current process
// user's SID. For directories, sets OICI so children inherit the restriction.
static PSECURITY_DESCRIPTOR BuildCurrentUserSecurityDescriptor(bool isDirectory)
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return nullptr;

    DWORD needed = 0;
    GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        CloseHandle(hToken);
        return nullptr;
    }

    std::vector<uint8_t> buf(needed);
    if (!GetTokenInformation(hToken, TokenUser, buf.data(), needed, &needed))
    {
        CloseHandle(hToken);
        return nullptr;
    }
    CloseHandle(hToken);

    auto* tokenUser = (TOKEN_USER*)buf.data();
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(tokenUser->User.Sid, &sidStr) || !sidStr)
        return nullptr;

    std::wstring sddl = isDirectory
        ? (L"D:P(A;OICI;FA;;;" + std::wstring(sidStr) + L")")
        : (L"D:P(A;;FA;;;" + std::wstring(sidStr) + L")");
    LocalFree(sidStr);

    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
        return nullptr;
    return sd;
}

static std::wstring BytesToHexLower(const uint8_t* data, size_t len)
{
    static const wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

static bool IsReservedDeviceName(const std::wstring& name)
{
    size_t dot = name.find(L'.');
    std::wstring stem = (dot == std::wstring::npos) ? name : name.substr(0, dot);
    for (auto& c : stem) c = (wchar_t)towupper(c);

    if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL")
        return true;
    return stem.size() == 4 &&
           (stem.compare(0, 3, L"COM") == 0 || stem.compare(0, 3, L"LPT") == 0) &&
           stem[3] >= L'1' && stem[3] <= L'9';
}

static std::wstring SanitizeTempFileName(const std::wstring& rawName, size_t maxLen)
{
    std::wstring s = rawName;
    size_t slash = s.find_last_of(L"\\/");
    if (slash != std::wstring::npos)
        s = s.substr(slash + 1);

    for (auto& c : s)
    {
        bool bidi = (c == 0x200E || c == 0x200F ||
                     (c >= 0x202A && c <= 0x202E) ||
                     (c >= 0x2066 && c <= 0x2069));
        if (c < 0x20 || c == 0x7F || bidi ||
            c == L'<' || c == L'>' || c == L':' || c == L'"' ||
            c == L'/' || c == L'\\' || c == L'|' || c == L'?' || c == L'*')
            c = L'_';
    }

    while (!s.empty() && (s.back() == L' ' || s.back() == L'.'))
        s.pop_back();
    if (s.empty() || s == L"." || s == L"..")
        s = L"file.bin";
    if (IsReservedDeviceName(s))
        s.insert(s.begin(), L'_');

    if (maxLen > 0 && s.size() > maxLen)
    {
        size_t dot = s.find_last_of(L'.');
        if (dot != std::wstring::npos && dot > 0 && s.size() - dot < maxLen - 1)
        {
            std::wstring ext = s.substr(dot);
            s = s.substr(0, maxLen - ext.size()) + ext;
        }
        else
        {
            s.resize(maxLen);
        }
        while (!s.empty() && (s.back() == L' ' || s.back() == L'.'))
            s.pop_back();
        if (s.empty())
            s = L"file.bin";
    }
    return s;
}

static std::wstring GetFileExtensionLower(const std::wstring& name)
{
    size_t dot = name.find_last_of(L'.');
    if (dot == std::wstring::npos || dot + 1 >= name.size())
        return L"";
    std::wstring ext = name.substr(dot + 1);
    for (auto& c : ext) c = (wchar_t)towlower(c);
    return ext;
}

static bool IsExecutableCapableExtension(const std::wstring& ext)
{
    if (ext.empty())
        return false;
    static const wchar_t* const kDangerousExts[] = {
        L"exe", L"com", L"scr", L"pif", L"msi", L"msp", L"mst",
        L"msix", L"msixbundle", L"appx", L"appxbundle", L"cpl",
        L"dll", L"ocx", L"sys", L"drv", L"efi", L"gadget",
        L"application", L"appref-ms", L"diagcab",
        L"theme", L"themepack", L"deskthemepack", L"printerexport",
        L"bat", L"cmd", L"ps1", L"ps1xml", L"ps2", L"ps2xml",
        L"psc1", L"psc2", L"psd1", L"psm1", L"pssc",
        L"vbs", L"vbe", L"js", L"jse", L"mjs", L"cjs",
        L"wsf", L"wsh", L"wsc", L"hta", L"sct", L"shb", L"shs",
        L"inf", L"ins", L"isp", L"reg",
        L"py", L"pyw", L"pyz", L"pyzw", L"rb", L"pl",
        L"sh", L"bash", L"ksh", L"zsh", L"php", L"awk", L"tcl",
        L"lnk", L"url", L"scf", L"library-ms", L"search-ms",
        L"searchconnector-ms", L"settingcontent-ms",
        L"msc", L"mmc", L"rdp", L"ica", L"website", L"xbap",
        L"docm", L"dotm", L"xlsm", L"xltm", L"xlam", L"xlsb",
        L"xll", L"wll", L"xlm", L"iqy", L"slk", L"appinstaller",
        L"pptm", L"potm", L"ppam", L"ppsm", L"sldm",
        L"mdb", L"mde", L"accdb", L"accde", L"accdr", L"accda", L"pub",
        L"chm", L"hlp", L"mht", L"mhtml", L"html", L"htm", L"xhtml",
        L"svg", L"xaml", L"xps", L"oxps", L"swf", L"xsl", L"xslt",
        L"diagpkg", L"cer", L"crt", L"der", L"pfx", L"p12",
        L"jar", L"jnlp", L"class", L"pyc",
        L"iso", L"img", L"vhd", L"vhdx", L"vmdk", L"cab",
    };
    for (const wchar_t* d : kDangerousExts)
    {
        if (ext == d)
            return true;
    }
    return false;
}

static bool ConfirmOpenExecutable(HWND hwnd, const std::wstring& fileName)
{
    std::wstring safeName = SanitizeTempFileName(fileName, 0);
    std::wstring ext = GetFileExtensionLower(safeName);
    if (!IsExecutableCapableExtension(ext))
        return true;

    std::wstring msg = L"\"" + safeName + L"\" has a file type (." + ext +
        L") that can execute code or scripts on your computer.\n\n"
        L"Opening it will launch it outside MCSN Vault using your system's default handler. "
        L"Only continue if you fully trust this file.\n\n"
        L"Open it anyway?";
    return MessageBoxW(hwnd, msg.c_str(), L"Security Warning",
                       MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

static bool EnsurePrivateDirectory(const std::wstring& path, PSECURITY_DESCRIPTOR sd)
{
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    if (CreateDirectoryW(path.c_str(), &sa))
    {
        DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES)
            SetFileAttributesW(path.c_str(), attrs | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        return true;
    }
    if (GetLastError() != ERROR_ALREADY_EXISTS)
        return false;

    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

// Removes empty leftover session directories from prior sessions that exited
// abnormally or while an external viewer still held a file open.
static void CleanupStaleSessionDirs(const std::wstring& sessionsRoot)
{
    std::wstring pattern = sessionsRoot + L"\\s_*";
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE)
        return;
    do
    {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            continue;
        std::wstring entry = fd.cFileName;
        if (entry == L"." || entry == L"..")
            continue;
        std::wstring dirPath = sessionsRoot + L"\\" + entry;
        // Share mode 0 fails if another live instance holds this dir open.
        // FILE_FLAG_DELETE_ON_CLOSE only deletes the directory when empty.
        HANDLE hStale = CreateFileW(
            dirPath.c_str(), DELETE | FILE_READ_ATTRIBUTES, 0, nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
            nullptr);
        if (hStale != INVALID_HANDLE_VALUE)
            CloseHandle(hStale);
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

// Creates (once per vault session) a private directory under %LOCALAPPDATA%
// (never %TEMP%) with a protected current-user-only DACL and a delete-on-close
// handle so the OS removes it once all files inside it are closed.
static bool EnsureSessionTempDir()
{
    if (g_sessionTempDirHandle != INVALID_HANDLE_VALUE && !g_sessionTempDir.empty())
        return true;

    PWSTR localAppData = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &localAppData)) ||
        !localAppData || localAppData[0] == L'\0')
    {
        if (localAppData) CoTaskMemFree(localAppData);
        return false;
    }
    std::wstring baseDir = localAppData;
    CoTaskMemFree(localAppData);
    while (!baseDir.empty() && (baseDir.back() == L'\\' || baseDir.back() == L'/'))
        baseDir.pop_back();

    PSECURITY_DESCRIPTOR sdDir = BuildCurrentUserSecurityDescriptor(true);
    if (!sdDir)
        return false;

    std::wstring appDir = baseDir + L"\\MCSN Vault";
    std::wstring sessionsRoot = appDir + L"\\sessions";
    if (!EnsurePrivateDirectory(appDir, sdDir) ||
        !EnsurePrivateDirectory(sessionsRoot, sdDir))
    {
        LocalFree(sdDir);
        return false;
    }

    CleanupStaleSessionDirs(sessionsRoot);

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sdDir;
    sa.bInheritHandle = FALSE;

    DWORD pid = GetCurrentProcessId();
    std::wstring dirPath;
    bool created = false;
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        uint8_t rnd[8] = {};
        if (!GenerateRandomBytes(rnd, sizeof(rnd)))
            break;
        dirPath = sessionsRoot + L"\\s_" + std::to_wstring(pid) + L"_" + BytesToHexLower(rnd, sizeof(rnd));
        if (CreateDirectoryW(dirPath.c_str(), &sa))
        {
            created = true;
            break;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS)
            break;
    }
    LocalFree(sdDir);
    if (!created)
        return false;

    HANDLE hDir = CreateFileW(
        dirPath.c_str(),
        DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
        nullptr);
    if (hDir == INVALID_HANDLE_VALUE)
    {
        RemoveDirectoryW(dirPath.c_str());
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hDir, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        CloseHandle(hDir);
        return false;
    }

    FILE_BASIC_INFO basic = {};
    basic.FileAttributes = info.dwFileAttributes | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    SetFileInformationByHandle(hDir, FileBasicInfo, &basic, sizeof(basic));

    g_sessionTempDir = dirPath;
    g_sessionTempDirHandle = hDir;
    return true;
}

// Creates a temporary file inside the per-session private directory (outside
// %TEMP%) with a protected current-user-only DACL and FILE_FLAG_DELETE_ON_CLOSE.
// The OS deletes the file when the last handle is closed, including on crash.
static HANDLE CreatePrivateTempHandle(const std::wstring& name, std::wstring& outPath)
{
    if (!EnsureSessionTempDir())
        return INVALID_HANDLE_VALUE;

    PSECURITY_DESCRIPTOR sd = BuildCurrentUserSecurityDescriptor(false);
    if (!sd)
        return INVALID_HANDLE_VALUE;

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    // Reserve room for "\\", 8-hex random prefix, "_", and slack for null.
    const size_t overhead = g_sessionTempDir.size() + 1 + 8 + 1 + 4;
    if (overhead >= MAX_PATH)
    {
        LocalFree(sd);
        return INVALID_HANDLE_VALUE;
    }
    std::wstring safeName = SanitizeTempFileName(name, MAX_PATH - overhead);

    HANDLE h = INVALID_HANDLE_VALUE;
    std::wstring target;
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        uint8_t rnd[4] = {};
        if (!GenerateRandomBytes(rnd, sizeof(rnd)))
            break;
        target = g_sessionTempDir + L"\\" + BytesToHexLower(rnd, sizeof(rnd)) + L"_" + safeName;

        // Share read/write/delete so an external viewer can open the file while
        // we keep our delete-on-close handle alive. CREATE_NEW avoids following
        // or overwriting any pre-existing file or reparse point.
        h = CreateFileW(
            target.c_str(),
            GENERIC_READ | GENERIC_WRITE | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
                FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_FILE_EXISTS)
            break;
    }
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE)
        return INVALID_HANDLE_VALUE;
    outPath = target;
    return h;
}

// Overwrites a session temp file with zeros before truncating and closing its
// delete-on-close handle. Files <= 128 MiB are zeroed in full; larger files
// zero the first 64 MiB and last 1 MiB so shutdown remains responsive.
static void ScrubAndCloseTempHandle(HANDLE& h)
{
    if (h == INVALID_HANDLE_VALUE)
        return;

    LARGE_INTEGER sz = {};
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0)
    {
        std::vector<uint8_t> zeros(64 * 1024, 0);
        auto zeroRange = [&](LONGLONG offset, LONGLONG length)
        {
            LARGE_INTEGER pos = {};
            pos.QuadPart = offset;
            if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN))
                return;
            LONGLONG remaining = length;
            while (remaining > 0)
            {
                DWORD chunk = (DWORD)std::min<LONGLONG>((LONGLONG)zeros.size(), remaining);
                DWORD written = 0;
                if (!WriteFile(h, zeros.data(), chunk, &written, nullptr) || written == 0)
                    break;
                remaining -= written;
            }
        };

        constexpr LONGLONG kFullScrubLimit = 128LL * 1024 * 1024;
        constexpr LONGLONG kHeadScrub = 64LL * 1024 * 1024;
        constexpr LONGLONG kTailScrub = 1LL * 1024 * 1024;
        if (sz.QuadPart <= kFullScrubLimit)
        {
            zeroRange(0, sz.QuadPart);
        }
        else
        {
            zeroRange(0, kHeadScrub);
            zeroRange(sz.QuadPart - kTailScrub, kTailScrub);
        }
    }

    LARGE_INTEGER zeroPos = {};
    if (SetFilePointerEx(h, zeroPos, nullptr, FILE_BEGIN))
        SetEndOfFile(h);
    FlushFileBuffers(h);
    CloseHandle(h);
    h = INVALID_HANDLE_VALUE;
}

static void CloseTempHandles()
{
    for (HANDLE& h : g_tempHandles)
        ScrubAndCloseTempHandle(h);
    g_tempHandles.clear();
    if (g_sessionTempDirHandle != INVALID_HANDLE_VALUE)
    {
        CloseHandle(g_sessionTempDirHandle);
        g_sessionTempDirHandle = INVALID_HANDLE_VALUE;
    }
    g_sessionTempDir.clear();
}

static void CloseTempHandle(HANDLE& h)
{
    ScrubAndCloseTempHandle(h);
}

static bool ConfirmExternalTempFile(HWND hwnd, const std::wstring& fileName)
{
    std::wstring msg = L"Opening \"" + fileName + L"\" in an external application will write a "
        L"decrypted copy to a temporary folder under:\n"
        L"%LOCALAPPDATA%\\MCSN Vault\\sessions\n\n"
        L"The external application may cache or retain copies on this host PC, and the "
        L"temporary file remains on disk until the viewer releases its file handle.\n\n"
        L"Continue and open externally?";
    return MessageBoxW(hwnd, msg.c_str(), L"Open Externally (Host Disk Notice)",
                       MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

// Decrypts the attachment at vault index `sel` and opens it. Non-chunked images
// and text are shown in-app without writing plaintext to %LOCALAPPDATA%. For
// external viewers, warns about host disk artifacts and uses a delete-on-close
// session temp file that is scrubbed on close.
static void OpenAttachment(HWND hwnd, int sel)
{
    if (sel < 0 || sel >= (int)g_vault.entries.size())
        return;
    const VaultEntry& entry = g_vault.entries[sel];
    if (!entry.hasAttachment || (!entry.fileStorage && entry.fileData.empty()))
    {
        ShowInfo(hwnd, L"This entry has no attached file.");
        return;
    }

    std::wstring name = entry.fileName;
    if (name.empty()) name = entry.title;
    name = SanitizeTempFileName(name, 0);

    if (!ConfirmOpenExecutable(hwnd, name))
        return;

    // Chunked attachments are decrypted straight to disk so multi-gigabyte
    // files never have to fit in memory.
    if (entry.fileStorage)
    {
        if (!ConfirmExternalTempFile(hwnd, name))
            return;

        std::wstring target;
        HANDLE hTemp = CreatePrivateTempHandle(name, target);
        if (hTemp == INVALID_HANDLE_VALUE)
        {
            ShowError(hwnd, L"Could not create a temporary file to open the attachment.");
            return;
        }

        // Large attachments take a while to decrypt, so show progress.
        ProgressDialog pd;
        bool showProgress = entry.fileStorage->plainSize >= 1024ull * 1024;
        if (showProgress)
            OpenProgressDialog(pd, hwnd, L"Opening File");

        struct DecryptCtx { ProgressDialog* pd; } dctx = { &pd };
        VaultProgressFn decryptProgress = [](void* ctx, uint64_t done, uint64_t total)
        {
            auto* c = (DecryptCtx*)ctx;
            if (!c->pd) return;
            UpdateProgressDialog(*c->pd, done, total);
        };

        bool decrypted = DecryptAttachmentToHandle(g_vault, (uint32_t)sel, hTemp,
                                                   showProgress ? decryptProgress : nullptr, &dctx);
        CloseProgressDialog(pd);
        if (!decrypted)
        {
            CloseTempHandle(hTemp);
            ShowError(hwnd, L"Failed to decrypt the file. The vault may be corrupted.");
            return;
        }
        FlushFileBuffers(hTemp);
        HINSTANCE res = ShellExecuteW(hwnd, L"open", target.c_str(), nullptr,
                                      g_sessionTempDir.c_str(), SW_SHOWNORMAL);
        if ((INT_PTR)res > 32)
        {
            g_tempHandles.push_back(hTemp);
            return;
        }
        CloseTempHandle(hTemp);

        // No associated application: offer to save a decrypted copy instead.
        std::wstring prompt = L"\"" + name + L"\" could not be opened with a default application.\n\n"
            L"Save a decrypted copy to disk?";
        if (MessageBoxW(hwnd, prompt.c_str(), L"Open File", MB_YESNO | MB_ICONQUESTION) == IDYES)
        {
            std::wstring savedPath;
            if (PromptSavePath(hwnd, name, savedPath))
            {
                ProgressDialog savePd;
                bool showSaveProgress = entry.fileStorage->plainSize >= 1024ull * 1024;
                if (showSaveProgress)
                    OpenProgressDialog(savePd, hwnd, L"Saving File");
                dctx.pd = showSaveProgress ? &savePd : nullptr;
                bool saved = DecryptAttachmentToFile(g_vault, (uint32_t)sel, savedPath,
                                                     showSaveProgress ? decryptProgress : nullptr, &dctx);
                CloseProgressDialog(savePd);
                if (saved)
                {
                    if (MessageBoxW(hwnd, L"Decrypted copy saved. Open it now?", L"Open File",
                                    MB_YESNO | MB_ICONINFORMATION) == IDYES &&
                        ConfirmOpenExecutable(hwnd, savedPath))
                        ShellExecuteW(hwnd, L"open", savedPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                else
                {
                    ShowError(hwnd, L"Failed to decrypt the file. The vault may be corrupted.");
                }
            }
        }
        return;
    }

    struct PlainGuard
    {
        std::vector<uint8_t>& v;
        explicit PlainGuard(std::vector<uint8_t>& vec) : v(vec) {}
        ~PlainGuard()
        {
            if (!v.empty())
                SecureZeroMemory(v.data(), v.size());
            v.clear();
            v.shrink_to_fit();
        }
    };

    std::vector<uint8_t> plain;
    PlainGuard plainGuard(plain);
    if (!DecryptAttachment(g_vault, (uint32_t)sel, plain))
    {
        ShowError(hwnd, L"Failed to decrypt the file. The vault may be corrupted.");
        return;
    }

    // Prefer in-app viewers so decrypted content stays in RAM and avoids
    // writing plaintext artifacts to %LOCALAPPDATA%.
    if (HasImageExtension(name) && ShowImageViewer(hwnd, name, plain))
        return;

    if (LooksLikeText(plain))
    {
        std::wstring text = BytesToDisplayText(plain);
        if (!plain.empty())
            SecureZeroMemory(plain.data(), plain.size());
        plain.clear();
        plain.shrink_to_fit();
        ShowTextViewer(hwnd, name, text);
        WipeWideString(text);
        return;
    }

    if (ConfirmExternalTempFile(hwnd, name))
    {
        bool opened = false;
        std::wstring target;
        HANDLE hTemp = CreatePrivateTempHandle(name, target);
        if (hTemp != INVALID_HANDLE_VALUE)
        {
            DWORD written = 0;
            bool wrote = true;
            uint64_t off = 0;
            while (off < plain.size())
            {
                DWORD toWrite = (DWORD)std::min<uint64_t>(64 * 1024, plain.size() - off);
                if (!WriteFile(hTemp, plain.data() + off, toWrite, &written, nullptr) || written != toWrite)
                {
                    wrote = false;
                    break;
                }
                off += toWrite;
            }
            if (wrote)
            {
                FlushFileBuffers(hTemp);
                HINSTANCE res = ShellExecuteW(hwnd, L"open", target.c_str(), nullptr,
                                              g_sessionTempDir.c_str(), SW_SHOWNORMAL);
                if ((INT_PTR)res > 32)
                {
                    g_tempHandles.push_back(hTemp);
                    opened = true;
                }
                else
                {
                    CloseTempHandle(hTemp);
                }
            }
            else
            {
                CloseTempHandle(hTemp);
            }
        }

        if (opened)
            return;
    }
    else
    {
        return;
    }

    // Binary content with no associated application: offer to save a copy.
    std::wstring prompt = L"\"" + name + L"\" could not be opened with a default application.\n\n"
        L"Save a decrypted copy to disk?";
    if (MessageBoxW(hwnd, prompt.c_str(), L"Open File", MB_YESNO | MB_ICONQUESTION) == IDYES)
    {
        std::wstring savedPath;
        if (SaveDecryptedFile(hwnd, name, plain, savedPath))
        {
            if (MessageBoxW(hwnd, L"Decrypted copy saved. Open it now?", L"Open File",
                            MB_YESNO | MB_ICONINFORMATION) == IDYES &&
                ConfirmOpenExecutable(hwnd, savedPath))
                ShellExecuteW(hwnd, L"open", savedPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    }
}

static std::wstring JoinExportPath(const std::wstring& base, const std::wstring& child)
{
    if (base.empty()) return child;
    if (child.empty()) return base;
    if (base.back() == L'\\' || base.back() == L'/')
        return base + child;
    return base + L"\\" + child;
}

static std::wstring SanitizeExportFolderSegment(const std::wstring& raw)
{
    std::wstring s = raw;
    while (!s.empty() && (s.back() == L' ' || s.back() == L'.'))
        s.pop_back();
    if (s.empty() || s == L"." || s == L"..")
        return L"";
    return SanitizeTempFileName(s, 0);
}

static std::vector<std::wstring> BuildSafeRelativeDirParts(const std::wstring& relPath)
{
    std::vector<std::wstring> parts;
    size_t start = 0;
    while (start < relPath.size())
    {
        size_t sep = relPath.find_first_of(L"\\/", start);
        size_t len = (sep == std::wstring::npos) ? (relPath.size() - start) : (sep - start);
        if (len > 0)
        {
            std::wstring seg = SanitizeExportFolderSegment(relPath.substr(start, len));
            if (!seg.empty())
                parts.push_back(std::move(seg));
        }
        if (sep == std::wstring::npos)
            break;
        start = sep + 1;
    }
    return parts;
}

static bool EnsureSingleExportDirectory(const std::wstring& path)
{
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES)
    {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }
    if (CreateDirectoryW(path.c_str(), nullptr))
        return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS)
    {
        attrs = GetFileAttributesW(path.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES &&
               (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }
    return false;
}

static bool EnsureExportDirectory(const std::wstring& exportRoot,
                                  const std::vector<std::wstring>& relParts,
                                  std::wstring& outDir)
{
    if (!EnsureSingleExportDirectory(exportRoot))
        return false;
    std::wstring cur = exportRoot;
    for (const auto& part : relParts)
    {
        cur = JoinExportPath(cur, part);
        if (!EnsureSingleExportDirectory(cur))
            return false;
    }
    outDir = std::move(cur);
    return true;
}

// Decrypts all files under a vault folder (preserving subfolder structure) to a user-chosen destination.
static void ExportFolder(HWND hwnd, const std::wstring& folder)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }

    std::vector<uint32_t> fileIndices;
    size_t skippedCount = 0;
    for (size_t i = 0; i < g_vault.entries.size(); ++i)
    {
        const VaultEntry& e = g_vault.entries[i];
        if (e.type != 2 || !CategoryInFolder(e.category, folder))
            continue;
        if (!e.hasAttachment || (!e.fileStorage && e.fileData.empty()))
        {
            ++skippedCount;
            continue;
        }
        fileIndices.push_back((uint32_t)i);
    }

    if (fileIndices.empty())
    {
        ShowInfo(hwnd, L"This folder contains no files to export.");
        return;
    }

    BROWSEINFOW bi = {};
    bi.hwndOwner = hwnd;
    bi.lpszTitle = L"Select a destination folder for the exported folder";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl)
        return;

    wchar_t destBuf[MAX_PATH] = {};
    bool gotPath = SHGetPathFromIDListW(pidl, destBuf) != FALSE;
    ILFree(pidl);
    if (!gotPath || destBuf[0] == L'\0')
        return;

    std::wstring destRoot = destBuf;
    while (destRoot.size() > 3 && (destRoot.back() == L'\\' || destRoot.back() == L'/'))
        destRoot.pop_back();

    size_t slash = folder.find_last_of(L'\\');
    std::wstring rawRootName = (slash == std::wstring::npos) ? folder : folder.substr(slash + 1);
    std::wstring rootName = SanitizeExportFolderSegment(rawRootName);
    if (rootName.empty())
        rootName = L"Exported Folder";
    std::wstring exportRoot = JoinExportPath(destRoot, rootName);

    auto toLower = [](std::wstring s) {
        for (auto& c : s) c = (wchar_t)towlower(c);
        return s;
    };

    struct ExportItem
    {
        uint32_t entryIndex = 0;
        std::vector<std::wstring> relParts;
        std::wstring destPath;
        std::wstring displayName;
        uint64_t plainSize = 0;
    };

    std::vector<ExportItem> plan;
    plan.reserve(fileIndices.size());
    std::unordered_set<std::wstring> usedPaths;
    uint64_t totalBytes = 0;

    for (uint32_t idx : fileIndices)
    {
        const VaultEntry& entry = g_vault.entries[idx];
        std::wstring relCategory;
        if (entry.category.size() > folder.size())
            relCategory = entry.category.substr(folder.size() + 1);

        std::vector<std::wstring> relParts = BuildSafeRelativeDirParts(relCategory);
        std::wstring destDir = exportRoot;
        for (const auto& part : relParts)
            destDir = JoinExportPath(destDir, part);

        std::wstring rawName = GetEntryDisplayFileName(entry);
        std::wstring safeName = SanitizeTempFileName(rawName.empty() ? L"file.bin" : rawName, 0);
        std::wstring candidateName = safeName;
        std::wstring candidatePath = JoinExportPath(destDir, candidateName);
        if (usedPaths.count(toLower(candidatePath)) != 0)
        {
            size_t dot = safeName.find_last_of(L'.');
            std::wstring stem = (dot != std::wstring::npos && dot > 0) ? safeName.substr(0, dot) : safeName;
            std::wstring ext = (dot != std::wstring::npos && dot > 0) ? safeName.substr(dot) : L"";
            for (int n = 2; ; ++n)
            {
                candidateName = stem + L" (" + std::to_wstring(n) + L")" + ext;
                candidatePath = JoinExportPath(destDir, candidateName);
                if (usedPaths.count(toLower(candidatePath)) == 0)
                    break;
            }
        }
        usedPaths.insert(toLower(candidatePath));

        uint64_t plainSize = 0;
        GetAttachmentPlaintextSize(g_vault, idx, plainSize);
        totalBytes += plainSize;

        ExportItem item;
        item.entryIndex = idx;
        item.relParts = std::move(relParts);
        item.destPath = std::move(candidatePath);
        item.displayName = std::move(candidateName);
        item.plainSize = plainSize;
        plan.push_back(std::move(item));
    }

    std::vector<std::vector<std::wstring>> extraDirs;
    for (const auto& sub : g_vault.folders)
    {
        if (sub == folder || !CategoryInFolder(sub, folder))
            continue;
        std::wstring rel = sub.substr(folder.size() + 1);
        extraDirs.push_back(BuildSafeRelativeDirParts(rel));
    }

    DWORD rootAttrs = GetFileAttributesW(exportRoot.c_str());
    if (rootAttrs != INVALID_FILE_ATTRIBUTES)
    {
        if ((rootAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            ShowError(hwnd, L"Cannot export to the selected destination because a file or link with that name already exists:\n" + exportRoot);
            return;
        }
        bool anyExisting = false;
        for (const auto& item : plan)
        {
            if (GetFileAttributesW(item.destPath.c_str()) != INVALID_FILE_ATTRIBUTES)
            {
                anyExisting = true;
                break;
            }
        }
        if (anyExisting)
        {
            std::wstring msg = L"One or more files already exist in:\n" + exportRoot +
                               L"\n\nOverwrite existing files?";
            if (MessageBoxW(hwnd, msg.c_str(), L"Confirm Overwrite",
                            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                return;
        }
    }

    if (!EnsureSingleExportDirectory(exportRoot))
    {
        ShowError(hwnd, L"Failed to create export folder:\n" + exportRoot);
        return;
    }

    ProgressDialog pd;
    bool showProgress = totalBytes >= 1024ull * 1024 || plan.size() > 1;
    if (showProgress)
        OpenProgressDialog(pd, hwnd, L"Exporting Folder");

    struct FolderDecryptCtx
    {
        ProgressDialog* pd;
        uint64_t completedBytes;
        uint64_t totalBytes;
    } fctx = { &pd, 0, totalBytes };

    VaultProgressFn decryptProgress = [](void* ctx, uint64_t done, uint64_t /*total*/)
    {
        auto* c = (FolderDecryptCtx*)ctx;
        if (!c->pd || c->totalBytes == 0) return;
        UpdateProgressDialog(*c->pd, c->completedBytes + done, c->totalBytes);
    };

    size_t failedDirs = 0;
    for (const auto& relParts : extraDirs)
    {
        std::wstring createdDir;
        if (!EnsureExportDirectory(exportRoot, relParts, createdDir))
            ++failedDirs;
    }

    size_t exportedCount = 0;
    size_t failedCount = 0;
    std::wstring firstFailedName;

    for (size_t i = 0; i < plan.size(); ++i)
    {
        const ExportItem& item = plan[i];
        std::wstring parentDir;
        bool ok = EnsureExportDirectory(exportRoot, item.relParts, parentDir);
        if (ok)
        {
            ok = DecryptAttachmentToFile(g_vault, item.entryIndex, item.destPath,
                                         (showProgress && totalBytes > 0) ? decryptProgress : nullptr,
                                         &fctx);
        }

        if (ok)
        {
            ++exportedCount;
        }
        else
        {
            ++failedCount;
            if (firstFailedName.empty())
                firstFailedName = item.displayName;
        }

        fctx.completedBytes += item.plainSize;
        if (showProgress)
        {
            if (totalBytes > 0)
                UpdateProgressDialog(pd, fctx.completedBytes, totalBytes);
            else
                UpdateProgressDialog(pd, (uint64_t)(i + 1), (uint64_t)plan.size());
        }
    }

    CloseProgressDialog(pd);

    if (failedCount == 0 && skippedCount == 0 && failedDirs == 0)
    {
        std::wstring msg = L"Folder exported successfully (" + std::to_wstring(exportedCount) +
                           (exportedCount == 1 ? L" file).\n" : L" files).\n") + exportRoot;
        ShowInfo(hwnd, msg);
    }
    else if (exportedCount == 0)
    {
        std::wstring msg = L"Failed to export folder contents (" + std::to_wstring(failedCount) + L" failed";
        if (skippedCount > 0)
            msg += L", " + std::to_wstring(skippedCount) + L" skipped";
        if (failedDirs > 0)
            msg += L", " + std::to_wstring(failedDirs) + L" subfolder(s) failed";
        msg += L").";
        if (!firstFailedName.empty())
            msg += L"\nFirst failure: " + firstFailedName;
        ShowError(hwnd, msg);
    }
    else
    {
        std::wstring msg = L"Folder exported with errors.\nExported: " + std::to_wstring(exportedCount) +
                           L"\nFailed: " + std::to_wstring(failedCount);
        if (skippedCount > 0)
            msg += L"\nSkipped (no attachment): " + std::to_wstring(skippedCount);
        if (failedDirs > 0)
            msg += L"\nSubfolders failed: " + std::to_wstring(failedDirs);
        if (!firstFailedName.empty())
            msg += L"\nFirst failure: " + firstFailedName;
        msg += L"\n\nDestination:\n" + exportRoot;
        ShowError(hwnd, msg);
    }
}

// Decrypts multiple selected files and/or folders into a user-chosen destination folder.
static void ExportSelectedItems(HWND hwnd,
                                const std::vector<std::wstring>& folders,
                                const std::vector<int>& fileIndices)
{
    auto toLower = [](std::wstring s) {
        for (auto& c : s) c = (wchar_t)towlower(c);
        return s;
    };

    bool hasAnyValidFile = false;
    for (int idx : fileIndices)
    {
        if (idx >= 0 && idx < (int)g_vault.entries.size())
        {
            const VaultEntry& e = g_vault.entries[idx];
            if (e.hasAttachment && (e.fileStorage || !e.fileData.empty()))
            {
                hasAnyValidFile = true;
                break;
            }
        }
    }
    if (!hasAnyValidFile && folders.empty())
    {
        ShowInfo(hwnd, L"The selected entries have no attached files to export.");
        return;
    }

    BROWSEINFOW bi = {};
    bi.hwndOwner = hwnd;
    bi.lpszTitle = L"Select a destination folder for the exported items";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl)
        return;

    wchar_t destBuf[MAX_PATH] = {};
    bool gotPath = SHGetPathFromIDListW(pidl, destBuf) != FALSE;
    ILFree(pidl);
    if (!gotPath || destBuf[0] == L'\0')
        return;

    std::wstring destRoot = destBuf;
    while (destRoot.size() > 3 && (destRoot.back() == L'\\' || destRoot.back() == L'/'))
        destRoot.pop_back();

    struct ExportItem
    {
        uint32_t entryIndex = 0;
        std::vector<std::wstring> relParts;
        std::wstring destPath;
        std::wstring displayName;
        uint64_t plainSize = 0;
    };

    std::vector<ExportItem> plan;
    std::vector<std::vector<std::wstring>> extraDirs;
    std::unordered_set<std::wstring> usedPaths;
    std::unordered_set<std::wstring> usedFolderRoots;
    std::unordered_set<int> includedEntries;
    size_t skippedCount = 0;
    uint64_t totalBytes = 0;

    auto addPlannedFile = [&](uint32_t idx, const std::vector<std::wstring>& relParts) {
        const VaultEntry& entry = g_vault.entries[idx];
        std::wstring destDir = destRoot;
        for (const auto& part : relParts)
            destDir = JoinExportPath(destDir, part);

        std::wstring rawName = GetEntryDisplayFileName(entry);
        std::wstring safeName = SanitizeTempFileName(rawName.empty() ? L"file.bin" : rawName, 0);
        std::wstring candidateName = safeName;
        std::wstring candidatePath = JoinExportPath(destDir, candidateName);
        if (usedPaths.count(toLower(candidatePath)) != 0)
        {
            size_t dot = safeName.find_last_of(L'.');
            std::wstring stem = (dot != std::wstring::npos && dot > 0) ? safeName.substr(0, dot) : safeName;
            std::wstring ext = (dot != std::wstring::npos && dot > 0) ? safeName.substr(dot) : L"";
            for (int n = 2; ; ++n)
            {
                candidateName = stem + L" (" + std::to_wstring(n) + L")" + ext;
                candidatePath = JoinExportPath(destDir, candidateName);
                if (usedPaths.count(toLower(candidatePath)) == 0)
                    break;
            }
        }
        usedPaths.insert(toLower(candidatePath));

        uint64_t plainSize = 0;
        GetAttachmentPlaintextSize(g_vault, idx, plainSize);
        totalBytes += plainSize;

        ExportItem item;
        item.entryIndex = idx;
        item.relParts = relParts;
        item.destPath = std::move(candidatePath);
        item.displayName = std::move(candidateName);
        item.plainSize = plainSize;
        plan.push_back(std::move(item));
    };

    for (const auto& folder : folders)
    {
        size_t slash = folder.find_last_of(L'\\');
        std::wstring rawRootName = (slash == std::wstring::npos) ? folder : folder.substr(slash + 1);
        std::wstring baseRootName = SanitizeExportFolderSegment(rawRootName);
        if (baseRootName.empty())
            baseRootName = L"Exported Folder";
        std::wstring rootName = baseRootName;
        if (usedFolderRoots.count(toLower(rootName)) != 0)
        {
            for (int n = 2; ; ++n)
            {
                rootName = baseRootName + L" (" + std::to_wstring(n) + L")";
                if (usedFolderRoots.count(toLower(rootName)) == 0)
                    break;
            }
        }
        usedFolderRoots.insert(toLower(rootName));

        extraDirs.push_back({ rootName });
        for (const auto& sub : g_vault.folders)
        {
            if (sub == folder || !CategoryInFolder(sub, folder))
                continue;
            std::wstring rel = sub.substr(folder.size() + 1);
            std::vector<std::wstring> parts = { rootName };
            std::vector<std::wstring> subParts = BuildSafeRelativeDirParts(rel);
            parts.insert(parts.end(), subParts.begin(), subParts.end());
            extraDirs.push_back(std::move(parts));
        }

        for (size_t i = 0; i < g_vault.entries.size(); ++i)
        {
            const VaultEntry& e = g_vault.entries[i];
            if (e.type != 2 || !CategoryInFolder(e.category, folder))
                continue;
            if (!includedEntries.insert((int)i).second)
                continue;
            if (!e.hasAttachment || (!e.fileStorage && e.fileData.empty()))
            {
                ++skippedCount;
                continue;
            }
            std::wstring relCategory;
            if (e.category.size() > folder.size())
                relCategory = e.category.substr(folder.size() + 1);
            std::vector<std::wstring> parts = { rootName };
            std::vector<std::wstring> subParts = BuildSafeRelativeDirParts(relCategory);
            parts.insert(parts.end(), subParts.begin(), subParts.end());
            addPlannedFile((uint32_t)i, parts);
        }
    }

    for (int idx : fileIndices)
    {
        if (idx < 0 || idx >= (int)g_vault.entries.size())
            continue;
        if (!includedEntries.insert(idx).second)
            continue;
        const VaultEntry& e = g_vault.entries[idx];
        if (!e.hasAttachment || (!e.fileStorage && e.fileData.empty()))
        {
            ++skippedCount;
            continue;
        }
        addPlannedFile((uint32_t)idx, {});
    }

    if (plan.empty() && extraDirs.empty())
    {
        ShowInfo(hwnd, L"No items available to export.");
        return;
    }

    bool anyExisting = false;
    for (const auto& item : plan)
    {
        if (GetFileAttributesW(item.destPath.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            anyExisting = true;
            break;
        }
    }
    if (anyExisting)
    {
        std::wstring msg = L"One or more files already exist in:\n" + destRoot +
                           L"\n\nOverwrite existing files?";
        if (MessageBoxW(hwnd, msg.c_str(), L"Confirm Overwrite",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
            return;
    }

    if (!EnsureSingleExportDirectory(destRoot))
    {
        ShowError(hwnd, L"Failed to access export destination:\n" + destRoot);
        return;
    }

    ProgressDialog pd;
    bool showProgress = totalBytes >= 1024ull * 1024 || plan.size() > 1;
    if (showProgress)
        OpenProgressDialog(pd, hwnd, L"Exporting");

    struct BulkDecryptCtx
    {
        ProgressDialog* pd;
        uint64_t completedBytes;
        uint64_t totalBytes;
    } bctx = { &pd, 0, totalBytes };

    VaultProgressFn decryptProgress = [](void* ctx, uint64_t done, uint64_t /*total*/)
    {
        auto* c = (BulkDecryptCtx*)ctx;
        if (!c->pd || c->totalBytes == 0) return;
        UpdateProgressDialog(*c->pd, c->completedBytes + done, c->totalBytes);
    };

    size_t failedDirs = 0;
    for (const auto& relParts : extraDirs)
    {
        std::wstring createdDir;
        if (!EnsureExportDirectory(destRoot, relParts, createdDir))
            ++failedDirs;
    }

    size_t exportedCount = 0;
    size_t failedCount = 0;
    std::wstring firstFailedName;

    for (size_t i = 0; i < plan.size(); ++i)
    {
        const ExportItem& item = plan[i];
        std::wstring parentDir;
        bool ok = item.relParts.empty() || EnsureExportDirectory(destRoot, item.relParts, parentDir);
        if (ok)
        {
            ok = DecryptAttachmentToFile(g_vault, item.entryIndex, item.destPath,
                                         (showProgress && totalBytes > 0) ? decryptProgress : nullptr,
                                         &bctx);
        }

        if (ok)
        {
            ++exportedCount;
        }
        else
        {
            ++failedCount;
            if (firstFailedName.empty())
                firstFailedName = item.displayName;
        }

        bctx.completedBytes += item.plainSize;
        if (showProgress)
        {
            if (totalBytes > 0)
                UpdateProgressDialog(pd, bctx.completedBytes, totalBytes);
            else
                UpdateProgressDialog(pd, (uint64_t)(i + 1), (uint64_t)plan.size());
        }
    }

    CloseProgressDialog(pd);

    if (failedCount == 0 && skippedCount == 0 && failedDirs == 0)
    {
        std::wstring msg = L"Export completed successfully (";
        if (!folders.empty())
        {
            msg += std::to_wstring(folders.size()) + (folders.size() == 1 ? L" folder" : L" folders");
            if (exportedCount > 0)
                msg += L", " + std::to_wstring(exportedCount) + (exportedCount == 1 ? L" file" : L" files");
        }
        else
        {
            msg += std::to_wstring(exportedCount) + (exportedCount == 1 ? L" file" : L" files");
        }
        msg += L").\n" + destRoot;
        ShowInfo(hwnd, msg);
    }
    else if (exportedCount == 0 && (plan.size() > 0 || failedDirs > 0 || skippedCount > 0))
    {
        std::wstring msg = L"Failed to export selected items (" + std::to_wstring(failedCount) + L" failed";
        if (skippedCount > 0)
            msg += L", " + std::to_wstring(skippedCount) + L" skipped";
        if (failedDirs > 0)
            msg += L", " + std::to_wstring(failedDirs) + L" folder(s) failed";
        msg += L").";
        if (!firstFailedName.empty())
            msg += L"\nFirst failure: " + firstFailedName;
        ShowError(hwnd, msg);
    }
    else
    {
        std::wstring msg = L"Export completed with errors.\nExported: " + std::to_wstring(exportedCount) +
                           L"\nFailed: " + std::to_wstring(failedCount);
        if (skippedCount > 0)
            msg += L"\nSkipped (no attachment): " + std::to_wstring(skippedCount);
        if (failedDirs > 0)
            msg += L"\nFolders failed: " + std::to_wstring(failedDirs);
        if (!firstFailedName.empty())
            msg += L"\nFirst failure: " + firstFailedName;
        msg += L"\n\nDestination:\n" + destRoot;
        ShowError(hwnd, msg);
    }
}

// Decrypts the selected file attachment(s) or folder(s) to a user-chosen destination.
void ExportSelectedFile(HWND hwnd)
{
    if (!g_vaultOpen)
    {
        ShowInfo(hwnd, L"Open a vault first.");
        return;
    }
    std::vector<std::wstring> folders;
    std::vector<int> fileIndices;
    GetSelectedFileRows(folders, fileIndices);
    if (folders.empty() && fileIndices.empty())
    {
        ShowInfo(hwnd, L"Select a file or folder to export.");
        return;
    }
    if (folders.size() == 1 && fileIndices.empty())
    {
        ExportFolder(hwnd, folders[0]);
        return;
    }
    if (folders.size() + fileIndices.size() > 1)
    {
        ExportSelectedItems(hwnd, folders, fileIndices);
        return;
    }
    int sel = fileIndices[0];
    if (sel < 0 || sel >= (int)g_vault.entries.size())
    {
        ShowInfo(hwnd, L"Select a file or folder to export.");
        return;
    }
    const VaultEntry& entry = g_vault.entries[sel];
    if (!entry.hasAttachment || (!entry.fileStorage && entry.fileData.empty()))
    {
        ShowInfo(hwnd, L"This entry has no attached file.");
        return;
    }

    std::wstring name = entry.fileName;
    size_t slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos)
        name = name.substr(slash + 1);
    if (name.empty()) name = entry.title;
    if (name.empty()) name = L"file.bin";

    std::wstring savedPath;
    if (!PromptSavePath(hwnd, name, savedPath))
        return;

    uint64_t plainSize = 0;
    GetAttachmentPlaintextSize(g_vault, (uint32_t)sel, plainSize);

    ProgressDialog pd;
    bool showProgress = plainSize >= 1024ull * 1024;
    if (showProgress)
        OpenProgressDialog(pd, hwnd, L"Exporting File");

    struct DecryptCtx { ProgressDialog* pd; } dctx = { &pd };
    VaultProgressFn decryptProgress = [](void* ctx, uint64_t done, uint64_t total)
    {
        auto* c = (DecryptCtx*)ctx;
        if (!c->pd) return;
        UpdateProgressDialog(*c->pd, done, total);
    };

    bool saved = DecryptAttachmentToFile(g_vault, (uint32_t)sel, savedPath,
                                         showProgress ? decryptProgress : nullptr, &dctx);
    CloseProgressDialog(pd);
    if (!saved)
    {
        ShowError(hwnd, L"Failed to export the file. The vault may be corrupted.");
        return;
    }

    ShowInfo(hwnd, L"File exported successfully.\n" + savedPath);
}

//
//  LOCK VAULT
//

void LockVaultAction(HWND hwnd, bool showMessage)
{
    if (!g_vaultOpen)
    {
        if (showMessage)
            ShowInfo(hwnd, L"No vault is open.");
        return;
    }

    KillTimer(g_hMainWnd, g_inactivityTimer);
    g_inactivityTimer = 0;

    // Invalidate any in-flight edit dialog before closing it.
    ++g_vaultLockGeneration;
    std::vector<HWND> openDlgs = g_openModalDialogs;
    for (auto it = openDlgs.rbegin(); it != openDlgs.rend(); ++it)
    {
        if (IsWindow(*it))
        {
            SendMessageW(*it, WM_CLOSE, 0, 0);
            if (IsWindow(*it))
                DestroyWindow(*it);
        }
    }

    ClearClipboard();
    ClearFileClipboard();
    CloseTempHandles();
    for (const auto& tf : g_tempFiles)
        SecureDeleteFile(tf);
    g_tempFiles.clear();
    LockVault(g_vault);
    g_vaultOpen = false;
    g_folderFilterIndex = 0;
    g_searchQuery.clear();
    g_sortColumn = -1;
    g_sortAscending = true;
    g_currentFolder.clear();
    RefreshFolderCombo();
    RefreshList();
    UpdateStatus();

    if (showMessage)
        ShowInfo(hwnd, L"Vault locked. Decrypted data has been cleared from memory.");
}

//
//  CLIPBOARD
//

static const UINT_PTR kClipboardTimerId = 2;
static const DWORD kClipboardRetryIntervalMs = 250;

static bool OpenClipboardWithRetry(HWND hwnd)
{
    static const DWORD kBackoffMs[] = { 10, 20, 40, 60, 80 };
    if (OpenClipboard(hwnd))
        return true;
    for (DWORD delay : kBackoffMs)
    {
        Sleep(delay);
        if (OpenClipboard(hwnd))
            return true;
    }
    return false;
}

static void CancelClipboardTimer()
{
    if (g_clipboardTimer)
    {
        if (g_hMainWnd && IsWindow(g_hMainWnd))
            KillTimer(g_hMainWnd, g_clipboardTimer);
        g_clipboardTimer = 0;
    }
}

static void ScheduleClipboardTimer(UINT intervalMs)
{
    if (g_hMainWnd && IsWindow(g_hMainWnd))
    {
        if (g_clipboardTimer)
            KillTimer(g_hMainWnd, g_clipboardTimer);
        g_clipboardTimer = SetTimer(g_hMainWnd, kClipboardTimerId, intervalMs, nullptr);
    }
}

static bool SetClipboardDwordZero(UINT cf)
{
    if (!cf)
        return false;
    DWORD zero = 0;
    HGLOBAL hFlag = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(zero));
    if (!hFlag)
        return false;
    void* p = GlobalLock(hFlag);
    if (!p)
    {
        GlobalFree(hFlag);
        return false;
    }
    memcpy(p, &zero, sizeof(zero));
    GlobalUnlock(hFlag);
    if (!SetClipboardData(cf, hFlag))
    {
        GlobalFree(hFlag);
        return false;
    }
    return true;
}

static void ScrubClipboardTextData()
{
    HANDLE hData = GetClipboardData(CF_UNICODETEXT);
    if (hData)
    {
        void* p = GlobalLock(hData);
        if (p)
        {
            SecureZeroMemory(p, GlobalSize(hData));
            GlobalUnlock(hData);
        }
    }
}

bool CopyToClipboard(HWND hwnd, const std::wstring& text)
{
    HWND clipOwner = (g_hMainWnd && IsWindow(g_hMainWnd)) ? g_hMainWnd : hwnd;
    if (!OpenClipboardWithRetry(clipOwner))
        return false;

    if (!EmptyClipboard())
    {
        CloseClipboard();
        return false;
    }
    // Previous clipboard contents (if any) are now cleared.
    g_clipboardHasSecret = false;
    CancelClipboardTimer();

    // Exclude copied secrets from Windows Clipboard History (Win+V), the cloud
    // clipboard, and clipboard monitors BEFORE placing the secret text. Each
    // format is a verified zero-filled DWORD; fail closed if any cannot be set.
    static const UINT cfHistory = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    static const UINT cfCloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    static const UINT cfMonitor = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    if (!SetClipboardDwordZero(cfHistory) ||
        !SetClipboardDwordZero(cfCloud) ||
        !SetClipboardDwordZero(cfMonitor))
    {
        EmptyClipboard();
        CloseClipboard();
        return false;
    }

    size_t byteLen = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, byteLen);
    if (!hMem)
    {
        EmptyClipboard();
        CloseClipboard();
        return false;
    }
    wchar_t* pMem = (wchar_t*)GlobalLock(hMem);
    if (!pMem)
    {
        GlobalFree(hMem);
        EmptyClipboard();
        CloseClipboard();
        return false;
    }
    memcpy(pMem, text.c_str(), byteLen);
    GlobalUnlock(hMem);

    if (!SetClipboardData(CF_UNICODETEXT, hMem))
    {
        void* pScrub = GlobalLock(hMem);
        if (pScrub)
        {
            SecureZeroMemory(pScrub, GlobalSize(hMem));
            GlobalUnlock(hMem);
        }
        GlobalFree(hMem);
        EmptyClipboard();
        CloseClipboard();
        return false;
    }

    // Verify text and all exclusion formats are actually present before closing.
    bool verified = IsClipboardFormatAvailable(CF_UNICODETEXT) &&
                    IsClipboardFormatAvailable(cfHistory) &&
                    IsClipboardFormatAvailable(cfCloud) &&
                    IsClipboardFormatAvailable(cfMonitor);
    if (!verified)
    {
        ScrubClipboardTextData();
        EmptyClipboard();
        CloseClipboard();
        return false;
    }

    CloseClipboard();

    // Schedule clipboard clear (stays armed until ClearClipboard succeeds).
    g_clipboardHasSecret = true;
    UINT timeoutMs = (UINT)((std::max)(5, g_clipboardTimeoutSeconds) * 1000);
    ScheduleClipboardTimer(timeoutMs);
    return true;
}

bool ClearClipboard()
{
    bool cleared = false;
    if (OpenClipboardWithRetry(g_hMainWnd))
    {
        // EmptyClipboard frees the data block without clearing it, so scrub
        // the text first to avoid leaving the password in heap memory.
        ScrubClipboardTextData();
        cleared = (EmptyClipboard() != FALSE);
        CloseClipboard();
    }
    if (cleared)
    {
        g_clipboardHasSecret = false;
        CancelClipboardTimer();
    }
    else if (g_clipboardHasSecret || g_clipboardTimer)
    {
        // Keep the timer alive on a short retry interval until clearing succeeds.
        ScheduleClipboardTimer(kClipboardRetryIntervalMs);
    }
    return cleared;
}

//
//  INACTIVITY TIMER
//

void ResetInactivityTimer()
{
    if (!g_vaultOpen) return;
    if (g_inactivityTimer)
        KillTimer(g_hMainWnd, g_inactivityTimer);
    g_inactivityTimer = SetTimer(g_hMainWnd, 1, g_inactivityMinutes * 60 * 1000, nullptr);
}

//
//  SEARCH
//

void ClearSearch(bool refresh)
{
    if (g_searchQuery.empty() && !refresh)
        return;
    g_searchQuery.clear();
    if (refresh)
    {
        RefreshList();
        UpdateStatus();
    }
    else
    {
        UpdateTabButtons();
    }
}

void PerformSearch(HWND hwnd)
{
    if (!g_vaultOpen || !g_hListCtrl) return;

    HWND dlg = CreateModalDialog(hwnd, L"Search", 480, 160, nullptr);
    if (!dlg) return;

    CreateControl(dlg, L"STATIC", L"Search:", WS_CHILD | WS_VISIBLE, 15, 15, 80, 20, NULL);
    HWND edSearch = CreateControl(dlg, L"EDIT", g_searchQuery.c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 100, 15, 360, 24, (HMENU)IDC_SEARCH_BOX);
    SendMessageW(edSearch, EM_SETSEL, 0, -1);
    CreateControl(dlg, L"BUTTON", L"Search", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 115, 80, 120, 32, (HMENU)IDOK);
    CreateControl(dlg, L"BUTTON", L"Clear", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 245, 80, 120, 32, (HMENU)IDCANCEL);

    std::wstring searchText;
    bool doSearch = false;

    auto handler = [&](HWND d, UINT msg, WPARAM wParam, LPARAM)
    {
        if (msg == WM_CLOSE)
        {
            DestroyWindow(d);
            return;
        }
        if (msg != WM_COMMAND)
            return;

        int id = LOWORD(wParam);
        if (id == IDCANCEL)
        {
            // Clear restores the unfiltered list.
            searchText.clear();
            doSearch = true;
            DestroyWindow(d);
            return;
        }
        if (id != IDOK)
            return;

        searchText = GetControlText(edSearch);
        doSearch = true;
        DestroyWindow(d);
    };

    SetPropW(dlg, kDialogProp, (HANDLE) new DialogHandler(handler));
    SetFocus(edSearch);
    RunModalDialog(dlg, hwnd);

    if (!doSearch) return;

    if (searchText.empty())
    {
        ClearSearch(true);
        return;
    }

    g_searchQuery = searchText;
    if (g_activeTab != 0 && g_folderFilterIndex != 0)
    {
        g_folderFilterIndex = 0;
        if (g_hFolderCombo)
            SendMessageW(g_hFolderCombo, CB_SETCURSEL, 0, 0);
    }
    RefreshList();
    UpdateStatus();
}

//
//  WNDPROC
//

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        // g_hMainWnd is assigned after CreateWindowExW returns, but the menu
        // state below needs it, so record the handle here.
        g_hMainWnd = hwnd;

        ApplyCaptureProtection(hwnd);

        g_sessionNotificationRegistered =
            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != FALSE;

        // Tab control: Files / Passwords / Notes / Credit Cards
        g_hTabCtrl = CreateWindowExW(0, WC_TABCONTROLW, L"",
            WS_CHILD | WS_VISIBLE | TCS_FOCUSNEVER,
            0, 0, 800, g_tabHeight, hwnd, (HMENU)IDC_MAIN_TABS, GetModuleHandleW(NULL), NULL);
        if (g_hTabCtrl)
        {
            TCITEMW ti = {};
            ti.mask = TCIF_TEXT;
            ti.pszText = const_cast<LPWSTR>(L"Files");
            TabCtrl_InsertItem(g_hTabCtrl, 0, &ti);
            ti.pszText = const_cast<LPWSTR>(L"Passwords");
            TabCtrl_InsertItem(g_hTabCtrl, 1, &ti);
            ti.pszText = const_cast<LPWSTR>(L"Notes");
            TabCtrl_InsertItem(g_hTabCtrl, 2, &ti);
            ti.pszText = const_cast<LPWSTR>(L"Credit Cards");
            TabCtrl_InsertItem(g_hTabCtrl, 3, &ti);
            TabCtrl_SetCurSel(g_hTabCtrl, g_activeTab);
        }

        // Create folder filter combobox
        g_hFolderCombo = CreateWindowExW(0, L"ComboBox", L"",
            WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
            0, 0, 240, 200, hwnd, (HMENU)1020, GetModuleHandleW(NULL), NULL);
        SendMessageW(g_hFolderCombo, CB_ADDSTRING, 0, (LPARAM)L"All Categories");

        // Files tab folder navigation: up button + current path
        g_hUpButton = CreateWindowExW(0, L"BUTTON", L"\u2191",
            WS_CHILD | BS_PUSHBUTTON | WS_TABSTOP,
            0, 0, 32, 24, hwnd, (HMENU)IDC_BTN_UP, GetModuleHandleW(NULL), NULL);
        g_hFolderPath = CreateWindowExW(0, L"STATIC", L"Root",
            WS_CHILD | SS_LEFT | SS_CENTERIMAGE,
            0, 0, 100, 20, hwnd, (HMENU)IDC_FOLDER_PATH, GetModuleHandleW(NULL), NULL);

        // Active search filter indicator and Clear Search button (shared across all tabs)
        g_hSearchLabel = CreateWindowExW(0, L"STATIC", L"",
            WS_CHILD | SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS | SS_NOPREFIX,
            0, 0, 100, 20, hwnd, (HMENU)IDC_SEARCH_LABEL, GetModuleHandleW(NULL), NULL);
        g_hClearSearchBtn = CreateWindowExW(0, L"BUTTON", L"\u00D7 Clear Search",
            WS_CHILD | BS_PUSHBUTTON | WS_TABSTOP,
            0, 0, 110, 24, hwnd, (HMENU)IDC_BTN_CLEAR_SEARCH, GetModuleHandleW(NULL), NULL);

        // Create list control (multi-select enabled across all tabs)
        g_hListCtrl = CreateWindowExW(0, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | WS_BORDER,
            0, 0, 800, 476, hwnd, NULL, GetModuleHandleW(NULL), NULL);
        SetWindowSubclass(g_hListCtrl, ListCtrlSubclassProc, 1, 0);
        ListView_SetExtendedListViewStyle(g_hListCtrl, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        {
            SHFILEINFOW sfi = {};
            HIMAGELIST sysImages = (HIMAGELIST)SHGetFileInfoW(L"C:\\", 0, &sfi, sizeof(sfi),
                SHGFI_SYSICONINDEX | SHGFI_SMALLICON);
            if (sysImages)
                ListView_SetImageList(g_hListCtrl, sysImages, LVSIL_SMALL);
        }
        SetListColumns();

        // Create status bar
        g_hStatus = CreateWindowExW(0, STATUSCLASSNAMEW, L"",
            WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
            0, 0, 0, 0, hwnd, (HMENU)1, GetModuleHandleW(NULL), NULL);

        // These controls bypass CreateControl(), so give them the UI font too.
        if (g_uiFont)
        {
            HWND mainControls[] = { g_hTabCtrl, g_hFolderCombo, g_hUpButton,
                                    g_hFolderPath, g_hSearchLabel, g_hClearSearchBtn,
                                    g_hListCtrl, g_hStatus };
            for (HWND control : mainControls)
            {
                if (control)
                    SendMessageW(control, WM_SETFONT, (WPARAM)g_uiFont, MAKELPARAM(TRUE, 0));
            }
        }

        // Create menu
        HMENU hMenu = CreateMenu();
        HMENU hFile = CreateMenu();
        AppendMenuW(hFile, MF_STRING, IDM_NEW_VAULT, L"&New Vault\tCtrl+N");
        AppendMenuW(hFile, MF_STRING, IDM_OPEN_VAULT, L"&Open Vault\tCtrl+O");
        AppendMenuW(hFile, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hFile, MF_STRING, IDM_EXPORT_VAULT, L"&Export Vault");
        AppendMenuW(hFile, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hFile, MF_STRING, IDM_LOCK_VAULT, L"&Lock Vault");
        AppendMenuW(hFile, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hFile, MF_STRING, IDM_EXIT, L"E&xit");
        
        HMENU hEntries = CreateMenu();
        AppendMenuW(hEntries, MF_STRING, IDM_ADD_ENTRY, L"&Add Entry");
        AppendMenuW(hEntries, MF_STRING, IDM_EDIT_ENTRY, L"&Edit Entry");
        AppendMenuW(hEntries, MF_STRING, IDM_DELETE_ENTRY, L"&Delete Entry");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_UPLOAD_FILE, L"&Upload File");
        AppendMenuW(hEntries, MF_STRING, IDM_ADD_FOLDER, L"&Upload Folder");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_COPY_FILE, L"&Copy");
        AppendMenuW(hEntries, MF_STRING, IDM_CUT_FILE, L"Cu&t");
        AppendMenuW(hEntries, MF_STRING, IDM_PASTE_FILE, L"&Paste");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_EXPORT_FILE, L"&Export");
        AppendMenuW(hEntries, MF_STRING, IDM_DELETE_FILE, L"&Delete");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_SELECT_ALL, L"Select &All\tCtrl+A");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_SEARCH, L"&Search\tCtrl+F");
        AppendMenuW(hEntries, MF_STRING | MF_GRAYED, IDM_CLEAR_SEARCH, L"&Clear Search\tEsc");
        AppendMenuW(hEntries, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hEntries, MF_STRING, IDM_MANAGE_CATEGORIES, L"Manage &Categories");

        g_hImportCsvMenu = CreatePopupMenu();
        AppendMenuW(g_hImportCsvMenu, MF_STRING, IDM_IMPORT_CSV_PASSWORDS, L"Import &Passwords");
        AppendMenuW(g_hImportCsvMenu, MF_STRING, IDM_IMPORT_CSV_NOTES, L"Import &Notes");
        AppendMenuW(g_hImportCsvMenu, MF_STRING, IDM_IMPORT_CSV_CARDS, L"Import &Credit Cards");

        g_hExportCsvMenu = CreatePopupMenu();
        AppendMenuW(g_hExportCsvMenu, MF_STRING, IDM_EXPORT_CSV_PASSWORDS, L"Export &Passwords");
        AppendMenuW(g_hExportCsvMenu, MF_STRING, IDM_EXPORT_CSV_NOTES, L"Export &Notes");
        AppendMenuW(g_hExportCsvMenu, MF_STRING, IDM_EXPORT_CSV_CARDS, L"Export &Credit Cards");

        g_hExportKdbxMenu = CreatePopupMenu();
        AppendMenuW(g_hExportKdbxMenu, MF_STRING, IDM_EXPORT_KDBX_PASSWORDS, L"&Passwords");
        AppendMenuW(g_hExportKdbxMenu, MF_STRING, IDM_EXPORT_KDBX_NOTES, L"&Notes");
        AppendMenuW(g_hExportKdbxMenu, MF_STRING, IDM_EXPORT_KDBX_CARDS, L"&Credit Cards");

        HMENU hTools = CreateMenu();
        AppendMenuW(hTools, MF_STRING, IDM_GENERATE_PW, L"&Generate Password");
        AppendMenuW(hTools, MF_STRING | MF_GRAYED, IDM_CHANGE_MASTER_PASSWORD, L"&Change Master Password");
        AppendMenuW(hTools, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hTools, MF_POPUP | MF_GRAYED, (UINT_PTR)g_hImportCsvMenu, L"&Import CSV");
        AppendMenuW(hTools, MF_POPUP | MF_GRAYED, (UINT_PTR)g_hExportCsvMenu, L"&Export CSV");
        AppendMenuW(hTools, MF_POPUP | MF_GRAYED, (UINT_PTR)g_hExportKdbxMenu, L"Export &KeePass KDBX");
        AppendMenuW(hTools, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hTools, MF_STRING, IDM_SETTINGS, L"&Settings");
        
        HMENU hHelp = CreateMenu();
        AppendMenuW(hHelp, MF_STRING, IDM_ABOUT, L"&About");
        AppendMenuW(hHelp, MF_STRING, IDM_SECURITY_NOTES, L"&Security Notes");
        
        AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hFile, L"&File");
        AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hEntries, L"&Entries");
        AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hTools, L"&Tools");
        AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hHelp, L"&Help");
        SetMenu(hwnd, hMenu);

        UpdateTabButtons();
        UpdateStatus();
        return 0;
    }

    case WM_INITMENUPOPUP:
        UpdateEntryMenu();
        return 0;

    case WM_COMMAND:
    {
        int cmd = LOWORD(wParam);
        if (HIWORD(wParam) == BN_CLICKED || HIWORD(wParam) == 0 || HIWORD(wParam) == CBN_SELCHANGE)
        {
            switch (cmd)
            {
            case IDC_BTN_UP:
                GoUpFolder();
                break;
            case IDC_BTN_CLEAR_SEARCH:
            case IDM_CLEAR_SEARCH:
                if (g_vaultOpen && !g_searchQuery.empty())
                    ClearSearch(true);
                break;
            case IDM_NEW_VAULT:
                if (CreateVaultDialog(hwnd))
                {
                    SyncCategoriesFromEntries();
                    SelectTab(0);
                    RefreshFolderCombo();
                    RefreshList();
                    UpdateStatus();
                    ResetInactivityTimer();
                }
                break;
            case IDM_OPEN_VAULT:
                if (OpenVaultDialog(hwnd))
                {
                    SyncCategoriesFromEntries();
                    SelectTab(0);
                    RefreshFolderCombo();
                    RefreshList();
                    UpdateStatus();
                    ResetInactivityTimer();
                }
                break;
            case IDM_EXPORT_VAULT:
                ExportVault(hwnd);
                break;
            case IDM_MANAGE_CATEGORIES:
                if (g_vaultOpen)
                    ManageCategoriesDialog(hwnd);
                break;
            case 1020:
            {
                int sel = (int)SendMessageW(g_hFolderCombo, CB_GETCURSEL, 0, 0);
                if (sel != CB_ERR && (sel != g_folderFilterIndex || !g_searchQuery.empty()))
                {
                    g_folderFilterIndex = sel;
                    g_searchQuery.clear();
                    RefreshList();
                    UpdateStatus();
                }
                break;
            }
            case IDM_LOCK_VAULT:
                LockVaultAction(hwnd);
                break;
            case IDM_EXIT:
                DestroyWindow(hwnd);
                break;
            case IDM_ADD_ENTRY:
                AddEntryForActiveTab(hwnd);
                break;
            case IDM_EDIT_ENTRY:
                EditSelectedEntry(hwnd);
                break;
            case IDM_VIEW_PASSWORD:
            case IDM_VIEW_NOTE:
                ViewSelectedEntry(hwnd);
                break;
            case IDM_DELETE_ENTRY:
                DeleteSelectedEntry(hwnd);
                break;
            case IDM_UPLOAD_FILE:
                UploadFileDialog(hwnd);
                break;
            case IDM_COPY_FILE:
                CopySelectedFileOrFolder(hwnd);
                break;
            case IDM_CUT_FILE:
                CutSelectedFileOrFolder(hwnd);
                break;
            case IDM_PASTE_FILE:
                PasteFileClipboard(hwnd);
                break;
            case IDM_EXPORT_FILE:
                ExportSelectedFile(hwnd);
                break;
            case IDM_ADD_FOLDER:
                UploadFolderAction(hwnd);
                break;
            case IDM_DELETE_FILE:
                DeleteSelectedEntry(hwnd);
                break;
            case IDM_SELECT_ALL:
                SelectAllEntries();
                break;
            case IDM_GENERATE_PW:
                GeneratePasswordDialog(hwnd);
                break;
            case IDM_CHANGE_MASTER_PASSWORD:
                if (g_vaultOpen)
                    ChangeMasterPasswordDialog(hwnd);
                else
                    ShowInfo(hwnd, L"Open a vault first.");
                break;
            case IDM_IMPORT_CSV_PASSWORDS:
                ImportCsvForType(hwnd, 0);
                break;
            case IDM_IMPORT_CSV_NOTES:
                ImportCsvForType(hwnd, 1);
                break;
            case IDM_IMPORT_CSV_CARDS:
                ImportCsvForType(hwnd, 3);
                break;
            case IDM_EXPORT_CSV_PASSWORDS:
                ExportCsvForType(hwnd, 0);
                break;
            case IDM_EXPORT_CSV_NOTES:
                ExportCsvForType(hwnd, 1);
                break;
            case IDM_EXPORT_CSV_CARDS:
                ExportCsvForType(hwnd, 3);
                break;
            case IDM_EXPORT_KDBX_PASSWORDS:
                ExportKdbxForType(hwnd, 0);
                break;
            case IDM_EXPORT_KDBX_NOTES:
                ExportKdbxForType(hwnd, 1);
                break;
            case IDM_EXPORT_KDBX_CARDS:
                ExportKdbxForType(hwnd, 3);
                break;
            case IDM_SEARCH:
                if (g_vaultOpen)
                    PerformSearch(hwnd);
                else
                    ShowInfo(hwnd, L"Open a vault first.");
                break;
            case IDM_SETTINGS:
                SettingsDialog(hwnd);
                break;
            case IDM_ABOUT:
                ShowInfo(hwnd,
                    L"MCSN Vault v.03\n\nA portable, Windows-native files, password, notes and credit cards manager.\n\n"
                    L"Encryption: Argon2id key derivation + AES-256-GCM\n"
                    L"Portable: runs without installation, works offline.\n"
                    L"No network connections. No telemetry. No cloud.");
                break;
            case IDM_SECURITY_NOTES:
                ShowInfo(hwnd,
                    L"Security Notes\n\n"
                    L"- Your master password is never stored in the vault file.\n"
                    L"- All vault content is encrypted with AES-256-GCM.\n"
                    L"- If you lose the master password, the vault CANNOT be recovered.\n"
                    L"- Make regular backups of your vault file.\n"
                    L"- Portable mode does not protect against someone with access to your unlocked computer or a copy of the vault file.\n"
                    L"- The vault auto-locks after a configurable period of inactivity.\n"
                    L"- Clipboard is cleared after a configurable timeout.\n"
                    L"- Decrypted data is kept in memory only while the vault is unlocked.");
                break;
            }
        }
        return 0;
    }
    
    case WM_TIMER:
    {
        if (wParam == 1 && g_inactivityTimer)
        {
            // Only lock if the user has actually been idle for the full timeout.
            LASTINPUTINFO lii = {};
            lii.cbSize = sizeof(lii);
            DWORD idleMs = 0;
            if (GetLastInputInfo(&lii))
                idleMs = GetTickCount() - lii.dwTime;
            DWORD timeoutMs = (DWORD)g_inactivityMinutes * 60 * 1000;
            if (idleMs < timeoutMs)
            {
                ResetInactivityTimer();
                return 0;
            }

            // Inactivity lock
            KillTimer(g_hMainWnd, g_inactivityTimer);
            g_inactivityTimer = 0;
            LockVaultAction(hwnd, false);
        }
        else if (wParam == kClipboardTimerId && g_clipboardTimer)
        {
            // Keep timer alive until ClearClipboard() succeeds.
            ClearClipboard();
        }
        return 0;
    }
    
    case WM_SIZE:
    {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        if (g_hStatus)
            SendMessageW(g_hStatus, WM_SIZE, 0, 0);
        LayoutMainWindow(w, h);
        return 0;
    }

    case WM_CONTEXTMENU:
    {
        if ((HWND)wParam == g_hListCtrl && g_vaultOpen && (g_activeTab == 1 || g_activeTab == 2 || g_activeTab == 3))
        {
            POINT pt = { (short)LOWORD(lParam), (short)HIWORD(lParam) };
            int row = -1;
            if (lParam == -1)
            {
                row = ListView_GetNextItem(g_hListCtrl, -1, LVNI_SELECTED);
                RECT rc = {};
                if (row >= 0)
                    ListView_GetItemRect(g_hListCtrl, row, &rc, LVIR_BOUNDS);
                else
                    GetClientRect(g_hListCtrl, &rc);
                pt.x = rc.left;
                pt.y = rc.bottom;
                ClientToScreen(g_hListCtrl, &pt);
            }
            else
            {
                POINT clientPt = pt;
                ScreenToClient(g_hListCtrl, &clientPt);
                LVHITTESTINFO hti = {};
                hti.pt = clientPt;
                row = ListView_HitTest(g_hListCtrl, &hti);
                if (row < 0)
                    return 0;
                if ((ListView_GetItemState(g_hListCtrl, row, LVIS_SELECTED) & LVIS_SELECTED) == 0)
                {
                    ListView_SetItemState(g_hListCtrl, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_SetItemState(g_hListCtrl, row, LVIS_SELECTED | LVIS_FOCUSED,
                                          LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_SetSelectionMark(g_hListCtrl, row);
                }
            }
            if (row < 0)
                return 0;

            UINT selectedCount = ListView_GetSelectedCount(g_hListCtrl);
            const wchar_t* editLabel = L"Edit Password";
            std::wstring deleteLabel = (selectedCount > 1)
                ? (L"Delete " + std::to_wstring(selectedCount) + L" Passwords")
                : L"Delete Password";
            if (g_activeTab == 2)
            {
                editLabel = L"Edit Note";
                deleteLabel = (selectedCount > 1)
                    ? (L"Delete " + std::to_wstring(selectedCount) + L" Notes")
                    : L"Delete Note";
            }
            else if (g_activeTab == 3)
            {
                editLabel = L"Edit Credit Card";
                deleteLabel = (selectedCount > 1)
                    ? (L"Delete " + std::to_wstring(selectedCount) + L" Credit Cards")
                    : L"Delete Credit Card";
            }
            HMENU popup = CreatePopupMenu();
            AppendMenuW(popup, MF_STRING, IDM_EDIT_ENTRY, editLabel);
            if (selectedCount > 1)
                EnableMenuItem(popup, IDM_EDIT_ENTRY, MF_BYCOMMAND | MF_GRAYED);
            AppendMenuW(popup, MF_STRING, IDM_DELETE_ENTRY, deleteLabel.c_str());

            SetForegroundWindow(hwnd);
            int cmd = TrackPopupMenu(popup, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                     pt.x, pt.y, 0, hwnd, nullptr);
            DestroyMenu(popup);
            PostMessage(hwnd, WM_NULL, 0, 0);
            if (cmd)
                SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(cmd, 0), 0);
            return 0;
        }
        if ((HWND)wParam == g_hListCtrl && g_activeTab == 0 && g_vaultOpen)
        {
            POINT pt = { (short)LOWORD(lParam), (short)HIWORD(lParam) };
            if (lParam == -1)
            {
                int row = ListView_GetNextItem(g_hListCtrl, -1, LVNI_SELECTED);
                RECT rc = {};
                if (row >= 0)
                    ListView_GetItemRect(g_hListCtrl, row, &rc, LVIR_BOUNDS);
                else
                    GetClientRect(g_hListCtrl, &rc);
                pt.x = rc.left;
                pt.y = rc.bottom;
                ClientToScreen(g_hListCtrl, &pt);
            }
            else
            {
                POINT clientPt = pt;
                ScreenToClient(g_hListCtrl, &clientPt);
                LVHITTESTINFO hti = {};
                hti.pt = clientPt;
                int hit = ListView_HitTest(g_hListCtrl, &hti);
                if (hit < 0)
                {
                    ListView_SetItemState(g_hListCtrl, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
                }
                else if ((ListView_GetItemState(g_hListCtrl, hit, LVIS_SELECTED) & LVIS_SELECTED) == 0)
                {
                    ListView_SetItemState(g_hListCtrl, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_SetItemState(g_hListCtrl, hit, LVIS_SELECTED | LVIS_FOCUSED,
                                          LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_SetSelectionMark(g_hListCtrl, hit);
                }
            }

            HMENU popup = CreatePopupMenu();
            AppendMenuW(popup, MF_STRING, IDM_COPY_FILE, L"Copy");
            AppendMenuW(popup, MF_STRING, IDM_CUT_FILE, L"Cut");
            AppendMenuW(popup, MF_STRING, IDM_PASTE_FILE, L"Paste");
            AppendMenuW(popup, MF_STRING, IDM_DELETE_FILE, L"Delete");
            AppendMenuW(popup, MF_STRING, IDM_EXPORT_FILE, L"Export");
            if (!g_fileClipboard.active)
                EnableMenuItem(popup, IDM_PASTE_FILE, MF_BYCOMMAND | MF_GRAYED);

            SetForegroundWindow(hwnd);
            int cmd = TrackPopupMenu(popup, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                     pt.x, pt.y, 0, hwnd, nullptr);
            DestroyMenu(popup);
            PostMessage(hwnd, WM_NULL, 0, 0);
            if (cmd)
                SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(cmd, 0), 0);
            return 0;
        }
        break;
    }

    case WM_NOTIFY:
    {
        LPNMHDR nmhdr = (LPNMHDR)lParam;
        if (nmhdr->hwndFrom == g_hTabCtrl && nmhdr->code == TCN_SELCHANGE)
        {
            int sel = TabCtrl_GetCurSel(g_hTabCtrl);
            if (sel >= 0 && sel != g_activeTab)
                SelectTab(sel);
            return 0;
        }
        if (nmhdr->hwndFrom == g_hListCtrl && nmhdr->code == LVN_ITEMCHANGED && g_hListCtrl)
        {
            LPNMLISTVIEW nmlv = (LPNMLISTVIEW)lParam;
            if (nmlv->iItem >= 0 && (nmlv->uNewState & LVIS_SELECTED))
                g_selectedEntry = nmlv->iItem;
            else if (nmlv->iItem >= 0 && (nmlv->uChanged & LVIF_STATE) &&
                     (nmlv->uOldState & LVIS_SELECTED) && !(nmlv->uNewState & LVIS_SELECTED))
                g_selectedEntry = ListView_GetNextItem(g_hListCtrl, -1, LVNI_SELECTED);
        }
        if (nmhdr->hwndFrom == g_hListCtrl && nmhdr->code == LVN_COLUMNCLICK)
        {
            LPNMLISTVIEW nmlv = (LPNMLISTVIEW)lParam;
            SortListByColumn(nmlv->iSubItem);
            return 0;
        }
        if (nmhdr->hwndFrom == g_hListCtrl && nmhdr->code == NM_RETURN)
        {
            if (g_activeTab == 0)
            {
                int row = ListView_GetNextItem(g_hListCtrl, -1, LVNI_SELECTED);
                if (row >= 0)
                {
                    LVITEMW lvi = {};
                    lvi.mask = LVIF_PARAM;
                    lvi.iItem = row;
                    if (ListView_GetItem(g_hListCtrl, &lvi))
                    {
                        if (lvi.lParam == kFolderRowParam)
                        {
                            wchar_t path[1024] = {};
                            ListView_GetItemText(g_hListCtrl, row, 2, path, 1024);
                            if (path[0])
                                NavigateToFolder(path);
                        }
                        else
                            OpenAttachment(hwnd, (int)lvi.lParam);
                    }
                }
            }
            else
                ViewSelectedEntry(hwnd);
            return 0;
        }
        if (nmhdr->hwndFrom == g_hListCtrl && nmhdr->code == NM_DBLCLK)
        {
            if (g_activeTab == 0)
            {
                // Open the double-clicked row directly; the selection may not
                // have been updated yet when the notification arrives.
                LPNMITEMACTIVATE nmia = (LPNMITEMACTIVATE)lParam;
                int sel = -1;
                if (nmia->iItem >= 0)
                {
                    LVITEMW lvi = {};
                    lvi.mask = LVIF_PARAM;
                    lvi.iItem = nmia->iItem;
                    if (ListView_GetItem(g_hListCtrl, &lvi))
                        sel = (int)lvi.lParam;
                }
                if (sel == (int)kFolderRowParam)
                {
                    // Folder row: enter it. The folder path is in column 2.
                    wchar_t path[1024] = {};
                    ListView_GetItemText(g_hListCtrl, nmia->iItem, 2, path, 1024);
                    if (path[0])
                        NavigateToFolder(path);
                }
                else if (sel < 0)
                    ShowInfo(hwnd, L"Select a file to view.");
                else
                    OpenAttachment(hwnd, sel);
            }
            else
                ViewSelectedEntry(hwnd);
            return 0;
        }
        return 0;
    }

    case WM_WTSSESSION_CHANGE:
        if (g_vaultOpen &&
            (wParam == WTS_SESSION_LOCK ||
             wParam == WTS_SESSION_LOGOFF ||
             wParam == WTS_CONSOLE_DISCONNECT))
        {
            LockVaultAction(hwnd, false);
        }
        return 0;

    case WM_POWERBROADCAST:
        if (g_vaultOpen && wParam == PBT_APMSUSPEND)
            LockVaultAction(hwnd, false);
        return TRUE;

    case WM_ENDSESSION:
        if (wParam && g_vaultOpen)
        {
            if (g_inactivityTimer)
            {
                KillTimer(hwnd, g_inactivityTimer);
                g_inactivityTimer = 0;
            }
            ClearClipboard();
            CancelClipboardTimer();
            ClearFileClipboard();
            CloseTempHandles();
            for (const auto& tf : g_tempFiles)
                SecureDeleteFile(tf);
            g_tempFiles.clear();
            LockVault(g_vault);
            g_vaultOpen = false;
        }
        return 0;

    case WM_CLOSE:
        if (g_vaultOpen)
        {
            if (MessageBoxW(hwnd,
                L"Close the application?\n\nThe vault will be locked and decrypted data cleared.",
                L"Exit", MB_OKCANCEL | MB_ICONQUESTION) != IDOK)
                return 0;
        }
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        if (g_sessionNotificationRegistered)
        {
            WTSUnRegisterSessionNotification(hwnd);
            g_sessionNotificationRegistered = false;
        }
        if (g_inactivityTimer)
        {
            KillTimer(hwnd, g_inactivityTimer);
            g_inactivityTimer = 0;
        }
        ClearClipboard();
        CancelClipboardTimer();
        ClearFileClipboard();
        CloseTempHandles();
        for (const auto& tf : g_tempFiles)
            SecureDeleteFile(tf);
        g_tempFiles.clear();
        if (g_vaultOpen)
        {
            LockVault(g_vault);
            g_vaultOpen = false;
        }
        PostQuitMessage(0);
        return 0;
    }
    
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

//
//  WINMAIN
//

int APIENTRY wWinMain(_In_ HINSTANCE hInstance, _In_ HINSTANCE hPrevInstance, _In_ LPWSTR pCmdLine, _In_ int nCmdShow)
{
    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(pCmdLine);

    // Restrict dynamic DLL loading to System32 to prevent DLL planting on portable media.
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
        SetDllDirectoryW(L"");

    g_hInstance = hInstance;

    INITCOMMONCONTROLSEX ccex = {};
    ccex.dwSize = sizeof(ccex);
    ccex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&ccex);

    // The system message font is the shell's Unicode UI font (Segoe UI on
    // current Windows), unlike the legacy "MS Shell Dlg" default that has no
    // Greek glyphs.
    NONCLIENTMETRICSW ncm = {};
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0))
    {
        ncm.lfMessageFont.lfCharSet = DEFAULT_CHARSET;
        g_uiFont = CreateFontIndirectW(&ncm.lfMessageFont);
    }
    if (!g_uiFont)
        g_uiFont = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    if (!g_uiFont)
        g_uiFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_MCSNPASSWORDS));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_SMALL));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszMenuName = nullptr;
    wc.lpszClassName = L"MCSNPasswordsWindow";
    
    if (!RegisterClassExW(&wc))
        return 1;
    
    g_hMainWnd = CreateWindowExW(
        0, L"MCSNPasswordsWindow", L"MCSN Vault v.03",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        nullptr, nullptr, hInstance, nullptr);
    
    if (!g_hMainWnd)
        return 1;
    
    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    // Accelerator table for keyboard shortcuts
    ACCEL accel[] = {
        { FVIRTKEY | FCONTROL, 'N', IDM_NEW_VAULT },
        { FVIRTKEY | FCONTROL, 'O', IDM_OPEN_VAULT },
        { FVIRTKEY | FCONTROL, 'F', IDM_SEARCH },
        { FVIRTKEY, VK_ESCAPE, IDM_CLEAR_SEARCH },
        { FVIRTKEY | FCONTROL, 'A', IDM_SELECT_ALL },
    };
    HACCEL hAccel = CreateAcceleratorTableW(accel, _countof(accel));

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0))
    {
        if (hAccel && TranslateAcceleratorW(g_hMainWnd, hAccel, &msg))
            continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (hAccel) DestroyAcceleratorTable(hAccel);

    // Cleanup
    CloseTempHandles();
    if (g_vaultOpen)
    {
        LockVault(g_vault);
        g_vaultOpen = false;
    }
    if (g_uiFont)
    {
        DeleteObject(g_uiFont);
        g_uiFont = nullptr;
    }

    return (int)msg.wParam;
}
