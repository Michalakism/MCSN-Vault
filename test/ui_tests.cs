// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// UI automation harness for MCSN Passwords.
// Launches the real app, drives the real Win32 dialogs and asserts on
// observable behaviour. Control IDs mirror Resource.h.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Automation;

static class Ui
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")]
    public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lp);
    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumProc cb, IntPtr lp);
    public delegate bool EnumProc(IntPtr hwnd, IntPtr lp);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassNameW(IntPtr h, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, string lp);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
    public static extern IntPtr SendMessageText(IntPtr h, uint msg, IntPtr wp, StringBuilder lp);
    [DllImport("user32.dll")]
    public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr wp, IntPtr lp,
        uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
    public static extern int GetWindowLongW(IntPtr h, int index);
    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")]
    public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")]
    public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")]
    public static extern IntPtr GetParent(IntPtr h);
    [DllImport("user32.dll")]
    public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")]
    public static extern IntPtr GetSubMenu(IntPtr hMenu, int pos);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetMenuStringW(IntPtr hMenu, uint uIDItem, StringBuilder lpString, int cchMax, uint flags);
    [DllImport("user32.dll")]
    public static extern uint GetMenuState(IntPtr hMenu, uint uId, uint uFlags);
    [DllImport("kernel32.dll")]
    public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")]
    public static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr addr, IntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll")]
    public static extern bool VirtualFreeEx(IntPtr proc, IntPtr addr, IntPtr size, uint type);
    [DllImport("kernel32.dll")]
    public static extern bool WriteProcessMemory(IntPtr proc, IntPtr addr, byte[] buf, IntPtr size, out IntPtr written);
    [DllImport("kernel32.dll")]
    public static extern bool ReadProcessMemory(IntPtr proc, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("user32.dll")]
    public static extern bool OpenClipboard(IntPtr h);
    [DllImport("user32.dll")]
    public static extern bool CloseClipboard();
    [DllImport("user32.dll")]
    public static extern IntPtr GetClipboardData(uint format);
    [DllImport("kernel32.dll")]
    public static extern IntPtr GlobalLock(IntPtr h);
    [DllImport("kernel32.dll")]
    public static extern bool GlobalUnlock(IntPtr h);

    public const uint PROCESS_VM_OPERATION = 0x0008;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_VM_WRITE = 0x0020;
    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_RELEASE = 0x8000;
    public const uint PAGE_READWRITE = 0x04;

    // A block of memory allocated inside another process. Common controls that
    // take a struct pointer (LVITEM, TCITEM, ...) dereference it in the target
    // process, so the struct has to be written there, not in our address space.
    public sealed class RemoteBuffer : IDisposable
    {
        IntPtr proc;
        public IntPtr Address { get; private set; }
        public IntPtr Process { get { return proc; } }

        public RemoteBuffer(IntPtr windowInTarget, byte[] data)
        {
            uint pid;
            GetWindowThreadProcessId(windowInTarget, out pid);
            proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, false, pid);
            if (proc == IntPtr.Zero) throw new Exception("OpenProcess failed");
            Address = VirtualAllocEx(proc, IntPtr.Zero, (IntPtr)data.Length, MEM_COMMIT, PAGE_READWRITE);
            if (Address == IntPtr.Zero)
            {
                CloseHandle(proc);
                proc = IntPtr.Zero;
                throw new Exception("VirtualAllocEx failed");
            }
            IntPtr written;
            if (!WriteProcessMemory(proc, Address, data, (IntPtr)data.Length, out written))
            {
                VirtualFreeEx(proc, Address, IntPtr.Zero, MEM_RELEASE);
                CloseHandle(proc);
                proc = IntPtr.Zero;
                throw new Exception("WriteProcessMemory failed");
            }
        }

        public void Dispose()
        {
            if (proc == IntPtr.Zero) return;
            VirtualFreeEx(proc, Address, IntPtr.Zero, MEM_RELEASE);
            CloseHandle(proc);
            proc = IntPtr.Zero;
        }
    }

    public const uint WM_COMMAND = 0x0111;
    public const uint WM_SETTEXT = 0x000C;
    public const uint WM_GETTEXT = 0x000D;
    public const uint WM_GETTEXTLENGTH = 0x000E;
    public const uint WM_NOTIFY = 0x004E;
    public const uint SMTO_ABORTIFHUNG = 0x0002;
    public const uint BM_CLICK = 0x00F5;
    public const uint BM_GETCHECK = 0x00F0;
    public const uint BM_SETCHECK = 0x00F1;
    public const uint WM_CLOSE = 0x0010;
    public const uint LVM_GETITEMCOUNT = 0x1004;
    public const uint LVM_GETITEMRECT = 0x100E;
    public const uint LVM_GETITEMTEXTW = 0x1073;
    public const uint LVM_GETNEXTITEM = 0x100C;
    public const uint LVM_SETITEMSTATE = 0x102B;
    public const uint LB_GETCOUNT = 0x018B;
    public const uint LB_GETTEXT = 0x0189;
    public const uint LB_GETTEXTLEN = 0x018A;
    public const uint LB_SETCURSEL = 0x0186;
    public const uint TCM_GETITEMCOUNT = 0x1304;
    public const int LVIS_FOCUSED = 0x0001;
    public const int LVIS_SELECTED = 0x0002;
    public const int LVNI_SELECTED = 0x0002;

    // ---- Resource.h control / command IDs ------------------------------
    public const int IDOK = 1;
    public const int IDCANCEL = 2;
    public const int IDYES = 6;

    public const int IDM_NEW_VAULT = 1001;
    public const int IDM_OPEN_VAULT = 201;
    public const int IDM_LOCK_VAULT = 202;
    public const int IDM_ADD_ENTRY = 204;
    public const int IDM_SEARCH = 206;
    public const int IDM_EDIT_ENTRY = 207;
    public const int IDM_DELETE_ENTRY = 208;
    public const int IDM_MANAGE_FOLDERS = 1013;
    public const int IDM_MANAGE_CATEGORIES = 3007;
    public const int IDM_GENERATE_PW = 2001;
    public const int IDM_SETTINGS = 2002;
    public const int IDM_CHANGE_MASTER_PASSWORD = 2003;
    public const int IDM_UPLOAD_FILE = 3003;
    public const int IDM_VIEW_FILE = 3004;
    public const int IDM_DELETE_FILE = 3006;
    public const int IDM_EXPORT_FILE = 3010;

    public const int IDC_MAIN_TABS = 1900;
    public const int IDC_BTN_UPLOAD = 1901;
    public const int IDC_BTN_VIEW = 1902;
    public const int IDC_BTN_DELETE = 1903;
    public const int IDC_BTN_ADD = 1904;
    public const int IDC_BTN_EDIT = 1905;
    public const int IDC_VIEW_TEXT = 1906;

    public const int IDC_VAULT_NAME = 1100;
    public const int IDC_VAULT_PASSWORD = 1101;
    public const int IDC_VAULT_PASSWORD_CONFIRM = 1102;

    public const int IDC_OPEN_PATH = 1200;
    public const int IDC_OPEN_BROWSE = 1201;
    public const int IDC_OPEN_PASSWORD = 1202;

    public const int IDC_ENTRY_TITLE = 1301;
    public const int IDC_ENTRY_USERNAME = 1302;
    public const int IDC_ENTRY_PASSWORD = 1303;
    public const int IDC_ENTRY_NOTES = 1305;
    public const int IDC_ENTRY_LAST_UPDATED = 1317;

    public const int IDC_CARD_NUMBER = 1320;
    public const int IDC_CARD_HOLDER = 1321;
    public const int IDC_CARD_EXPIRATION = 1322;
    public const int IDC_CARD_CVV = 1323;
    public const int IDC_CARD_COPY_NUMBER = 1324;
    public const int IDC_CARD_COPY_HOLDER = 1325;
    public const int IDC_CARD_COPY_EXP = 1326;
    public const int IDC_CARD_COPY_CVV = 1327;

    public const int IDC_GEN_LENGTH = 1400;
    public const int IDC_GEN_SYMBOLS = 1404;
    public const int IDC_GEN_RESULT = 1406;
    public const int IDC_GEN_STRENGTH = 1407;
    public const int IDC_GEN_REGENERATE = 1409;

    public const int IDC_SEARCH_BOX = 1500;

    public const int IDC_FOLDER_LIST = 1700;
    public const int IDC_FOLDER_ADD = 1701;
    public const int IDC_FOLDER_RENAME = 1702;
    public const int IDC_FOLDER_DELETE = 1703;

    public const int IDC_PROMPT_TEXT = 1800;

    public static string Text(IntPtr h)
    {
        if (h == IntPtr.Zero) return "";
        int n = (int)SendMessageW(h, WM_GETTEXTLENGTH, IntPtr.Zero, IntPtr.Zero);
        var sb = new StringBuilder(n + 2);
        SendMessageText(h, WM_GETTEXT, (IntPtr)(n + 1), sb);
        return sb.ToString();
    }

    public static string Cls(IntPtr h)
    {
        var sb = new StringBuilder(256);
        GetClassNameW(h, sb, 256);
        return sb.ToString();
    }

    public static List<IntPtr> Children(IntPtr parent)
    {
        var list = new List<IntPtr>();
        EnumChildWindows(parent, (h, l) => { list.Add(h); return true; }, IntPtr.Zero);
        return list;
    }

    public static IntPtr ById(IntPtr parent, int id)
    {
        foreach (var c in Children(parent))
            if (GetDlgCtrlID(c) == id) return c;
        return IntPtr.Zero;
    }

    public static IntPtr ByClass(IntPtr parent, string cls)
    {
        foreach (var c in Children(parent))
            if (Cls(c) == cls) return c;
        return IntPtr.Zero;
    }

    public static IntPtr TopLevel(string title)
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) =>
        {
            if (IsWindowVisible(h) && Text(h) == title) { found = h; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    // Any visible top-level window of the given process whose class is cls.
    public static IntPtr TopLevelOf(uint pid, string cls)
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) =>
        {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h) && Cls(h) == cls) { found = h; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static void Click(IntPtr parent, int id)
    {
        var b = ById(parent, id);
        if (b == IntPtr.Zero) throw new Exception("control " + id + " not found");
        SendMessageW(b, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }

    // Posts BM_CLICK instead of sending it. Use this when the click opens a
    // modal dialog: a synchronous SendMessage would block this thread inside
    // the app's nested modal loop, so the dialog could never be observed.
    public static void ClickAsync(IntPtr parent, int id)
    {
        var b = ById(parent, id);
        if (b == IntPtr.Zero) throw new Exception("control " + id + " not found");
        PostMessageW(b, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }

    public static void SetText(IntPtr parent, int id, string text)
    {
        var e = ById(parent, id);
        if (e == IntPtr.Zero) throw new Exception("control " + id + " not found");
        SendMessageW(e, WM_SETTEXT, IntPtr.Zero, text);
    }

    // Notify the parent that an edit's contents changed (EN_CHANGE).
    public static void NotifyEdit(IntPtr parent, int id)
    {
        var e = ById(parent, id);
        if (e == IntPtr.Zero) return;
        SendMessageW(parent, WM_COMMAND, (IntPtr)((0x0300 << 16) | id), e);
    }

    public static void DumpChildren(IntPtr parent)
    {
        EnumChildWindows(parent, (h, l) => { Console.WriteLine("      child 0x" + h.ToString("X") + " cls=" + Cls(h) + " id=" + GetDlgCtrlID(h) + " text='" + Text(h) + "'"); return true; }, IntPtr.Zero);
    }

    public static void DumpWindows(uint pid)
    {
        EnumWindows((h, l) =>
        {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid)
                Console.WriteLine("    win 0x" + h.ToString("X") + " cls=" + Cls(h) +
                    " vis=" + IsWindowVisible(h) + " en=" + IsWindowEnabled(h) +
                    " title='" + Text(h) + "'");
            return true;
        }, IntPtr.Zero);
    }

    public static IntPtr WaitTopLevel(string title, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            var h = TopLevel(title);
            if (h != IntPtr.Zero) return h;
            Thread.Sleep(50);
        }
        return IntPtr.Zero;
    }

    // The process also owns other #32770 windows (tooltips, IME helpers), so
    // the common file dialog is identified by its title as well as its class.
    public static IntPtr FileDialog(uint pid, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((h, l) =>
            {
                uint p; GetWindowThreadProcessId(h, out p);
                if (p != pid || !IsWindowVisible(h) || Cls(h) != "#32770") return true;
                var t = Text(h);
                if (t == "Open" || t == "Save" || t == "Save As") { found = h; return false; }
                return true;
            }, IntPtr.Zero);
            if (found != IntPtr.Zero) return found;
            Thread.Sleep(50);
        }
        return IntPtr.Zero;
    }

    public static IntPtr WaitTopLevelOf(uint pid, string cls, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            var h = TopLevelOf(pid, cls);
            if (h != IntPtr.Zero) return h;
            Thread.Sleep(50);
        }
        return IntPtr.Zero;
    }

    public static IntPtr WaitMessageBox(uint pid, IntPtr exclude, string title, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((h, l) =>
            {
                uint p; GetWindowThreadProcessId(h, out p);
                if (p != pid || h == exclude || !IsWindowVisible(h) || Cls(h) != "#32770") return true;
                if (Text(h) == title) { found = h; return false; }
                return true;
            }, IntPtr.Zero);
            if (found != IntPtr.Zero) return found;
            Thread.Sleep(25);
        }
        return IntPtr.Zero;
    }

    public static bool WaitGone(IntPtr h, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            if (!IsWindow(h)) return true;
            Thread.Sleep(50);
        }
        return !IsWindow(h);
    }

    public static int ListCount(IntPtr main)
    {
        var lv = ByClass(main, "SysListView32");
        if (lv == IntPtr.Zero) return -1;
        return (int)SendMessageW(lv, LVM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero);
    }

    public static int SelectedRow(IntPtr main)
    {
        var lv = ByClass(main, "SysListView32");
        if (lv == IntPtr.Zero) return -1;
        return (int)SendMessageW(lv, LVM_GETNEXTITEM, (IntPtr)(-1), (IntPtr)LVNI_SELECTED);
    }

    // ---- list box helpers (Manage Folders) ------------------------------
    public static int ListBoxCount(IntPtr parent, int id)
    {
        var lb = ById(parent, id);
        if (lb == IntPtr.Zero) return -1;
        return (int)SendMessageW(lb, LB_GETCOUNT, IntPtr.Zero, IntPtr.Zero);
    }

    public static void ListBoxSelect(IntPtr parent, int id, int index)
    {
        var lb = ById(parent, id);
        if (lb == IntPtr.Zero) throw new Exception("control " + id + " not found");
        SendMessageW(lb, LB_SETCURSEL, (IntPtr)index, IntPtr.Zero);
    }

    // The prompt's OK is posted, so the app thread appends the folder after
    // the prompt window is gone; poll instead of sampling once.
    public static bool WaitListBoxCount(IntPtr parent, int id, int expected, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            if (ListBoxCount(parent, id) == expected) return true;
            Thread.Sleep(50);
        }
        return ListBoxCount(parent, id) == expected;
    }

    public static string ListBoxItem(IntPtr parent, int id, int index)
    {
        var lb = ById(parent, id);
        if (lb == IntPtr.Zero) return "";
        int n = (int)SendMessageW(lb, LB_GETTEXTLEN, (IntPtr)index, IntPtr.Zero);
        if (n < 0) return "";
        var sb = new StringBuilder(n + 2);
        SendMessageText(lb, LB_GETTEXT, (IntPtr)index, sb);
        return sb.ToString();
    }

    public static bool WaitListBoxItem(IntPtr parent, int id, int index, string expected, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            if (ListBoxItem(parent, id, index) == expected) return true;
            Thread.Sleep(50);
        }
        return ListBoxItem(parent, id, index) == expected;
    }

    // ---- tab control helpers -------------------------------------------
    // The tab control is a cross-process common control: TCM_GETITEMW needs a
    // remote buffer and crashes the app, so tab labels and selection go through
    // UI Automation, which is what an assistive client would use anyway.
    public static IntPtr TabControl(IntPtr main)
    {
        return ByClass(main, "SysTabControl32");
    }

    public static int TabCount(IntPtr main)
    {
        var tc = TabControl(main);
        if (tc == IntPtr.Zero) return -1;
        return (int)SendMessageW(tc, TCM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero);
    }

    static AutomationElement TabElement(IntPtr main)
    {
        var root = AutomationElement.FromHandle(main);
        return root.FindFirst(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Tab));
    }

    static AutomationElementCollection TabItems(IntPtr main)
    {
        var tab = TabElement(main);
        if (tab == null) return null;
        return tab.FindAll(TreeScope.Children,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.TabItem));
    }

    public static string TabText(IntPtr main, int index)
    {
        var items = TabItems(main);
        if (items == null || index >= items.Count) return "";
        return items[index].Current.Name;
    }

    public static int TabSelected(IntPtr main)
    {
        var items = TabItems(main);
        if (items == null) return -1;
        for (int i = 0; i < items.Count; i++)
        {
            var sel = (SelectionItemPattern)items[i].GetCurrentPattern(SelectionItemPattern.Pattern);
            if (sel.Current.IsSelected) return i;
        }
        return -1;
    }

    // Selects a tab through UI Automation, which raises the same TCN_SELCHANGE
    // notification a mouse click does.
    public static void SelectTab(IntPtr main, int index)
    {
        var items = TabItems(main);
        if (items == null || index >= items.Count) throw new Exception("tab " + index + " not found");
        var sel = (SelectionItemPattern)items[index].GetCurrentPattern(SelectionItemPattern.Pattern);
        sel.Select();
        Thread.Sleep(300);
    }

    // Selects a list view row. LVITEMW puts state at offset 12 and stateMask at
    // 16 on both x86 and x64 (they precede the first pointer member). The
    // LVITEM has to live in the target process: a local pointer would make the
    // app dereference our address space and crash.
    public static void SelectRow(IntPtr main, int row)
    {
        var lv = ByClass(main, "SysListView32");
        if (lv == IntPtr.Zero) throw new Exception("list view not found");
        var item = new byte[IntPtr.Size == 8 ? 88 : 60];
        BitConverter.GetBytes(0x0008).CopyTo(item, 0); // LVIF_STATE
        BitConverter.GetBytes(LVIS_SELECTED | LVIS_FOCUSED).CopyTo(item, 12);
        BitConverter.GetBytes(LVIS_SELECTED | LVIS_FOCUSED).CopyTo(item, 16);
        RemoteBuffer remote = null;
        try
        {
            remote = new RemoteBuffer(lv, item);
            SendMessageW(lv, LVM_SETITEMSTATE, (IntPtr)row, remote.Address);
        }
        finally { if (remote != null) remote.Dispose(); }
        Thread.Sleep(150);
    }

    public static string ListSubItemText(IntPtr main, int row, int subItem)
    {
        var lv = ByClass(main, "SysListView32");
        if (lv == IntPtr.Zero) return "";
        int itemSize = IntPtr.Size == 8 ? 88 : 60;
        int textBytes = 512;
        var textBuf = new byte[textBytes];
        RemoteBuffer remoteText = null;
        RemoteBuffer remoteItem = null;
        try
        {
            remoteText = new RemoteBuffer(lv, textBuf);
            var item = new byte[itemSize];
            BitConverter.GetBytes(0x0001).CopyTo(item, 0); // LVIF_TEXT
            BitConverter.GetBytes(row).CopyTo(item, 4);
            BitConverter.GetBytes(subItem).CopyTo(item, 8);
            if (IntPtr.Size == 8)
            {
                BitConverter.GetBytes(remoteText.Address.ToInt64()).CopyTo(item, 24);
                BitConverter.GetBytes(textBytes / 2).CopyTo(item, 32);
            }
            else
            {
                BitConverter.GetBytes(remoteText.Address.ToInt32()).CopyTo(item, 20);
                BitConverter.GetBytes(textBytes / 2).CopyTo(item, 24);
            }
            remoteItem = new RemoteBuffer(lv, item);
            SendMessageW(lv, LVM_GETITEMTEXTW, (IntPtr)row, remoteItem.Address);
            IntPtr read;
            if (!ReadProcessMemory(remoteText.Process, remoteText.Address, textBuf, (IntPtr)textBytes, out read))
                return "";
            string s = Encoding.Unicode.GetString(textBuf);
            int nul = s.IndexOf('\0');
            return nul >= 0 ? s.Substring(0, nul) : s;
        }
        finally
        {
            if (remoteItem != null) remoteItem.Dispose();
            if (remoteText != null) remoteText.Dispose();
        }
    }

    // True when the edit control has ES_PASSWORD, i.e. its text is masked.
    public static bool IsPasswordEdit(IntPtr h)
    {
        if (h == IntPtr.Zero) return false;
        return (GetWindowLongW(h, -16) & 0x0020) != 0;
    }

    // Reads CF_UNICODETEXT from the clipboard.
    public static string ClipboardText()
    {
        string result = "";
        for (int i = 0; i < 20; i++)
        {
            if (!OpenClipboard(IntPtr.Zero)) { Thread.Sleep(50); continue; }
            try
            {
                IntPtr h = GetClipboardData(13); // CF_UNICODETEXT
                if (h != IntPtr.Zero)
                {
                    IntPtr p = GlobalLock(h);
                    if (p != IntPtr.Zero)
                    {
                        result = Marshal.PtrToStringUni(p) ?? "";
                        GlobalUnlock(h);
                    }
                }
            }
            finally { CloseClipboard(); }
            break;
        }
        return result;
    }

    // Waits for a child control to exist: a dialog window is visible before its
    // children have been created.
    public static IntPtr WaitById(IntPtr parent, int id, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            var h = ById(parent, id);
            if (h != IntPtr.Zero) return h;
            Thread.Sleep(50);
        }
        return IntPtr.Zero;
    }

    // Clicks a Copy button, reads the clipboard, and dismisses the confirmation.
    // The click is posted because the handler shows a modal confirmation box.
    public static string CopyAndRead(IntPtr dlg, int copyId, string boxTitle)
    {
        ClickAsync(dlg, copyId);
        var box = WaitTopLevel(boxTitle, 3000);
        string text = ClipboardText();
        if (box != IntPtr.Zero)
        {
            var ok = WaitById(box, IDOK, 3000);
            if (ok != IntPtr.Zero) SendMessageW(ok, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            WaitGone(box, 3000);
        }
        return text;
    }

    // Double-clicks a list row the way a real user does: the list view itself
    // raises NM_DBLCLK on its parent when it receives WM_LBUTTONDBLCLK.
    public static void DoubleClickRow(IntPtr main, int row)
    {
        var lv = ByClass(main, "SysListView32");
        if (lv == IntPtr.Zero) throw new Exception("list view not found");
        int x = 60, y = 30;
        var rect = new byte[16];
        RemoteBuffer remote = null;
        try
        {
            remote = new RemoteBuffer(lv, rect);
            SendMessageW(lv, LVM_GETITEMRECT, (IntPtr)row, remote.Address);
            IntPtr read;
            ReadProcessMemory(remote.Process, remote.Address, rect, (IntPtr)16, out read);
            int left = BitConverter.ToInt32(rect, 0), top = BitConverter.ToInt32(rect, 4);
            int right = BitConverter.ToInt32(rect, 8), bottom = BitConverter.ToInt32(rect, 12);
            if (right > left && bottom > top)
            {
                x = (left + right) / 2;
                y = (top + bottom) / 2;
            }
        }
        finally { if (remote != null) remote.Dispose(); }
        IntPtr lp = (IntPtr)((y << 16) | (x & 0xFFFF));
        // Posted, not sent: the double-click opens a modal dialog, so a
        // synchronous send would block until the dialog is closed.
        PostMessageW(lv, 0x0201, (IntPtr)1, lp); // WM_LBUTTONDOWN
        PostMessageW(lv, 0x0202, IntPtr.Zero, lp); // WM_LBUTTONUP
        Thread.Sleep(50);
        PostMessageW(lv, 0x0203, (IntPtr)1, lp); // WM_LBUTTONDBLCLK
        Thread.Sleep(500);
    }

    // DestroyWindow returns before the app thread finishes the work that
    // follows the modal loop (RefreshList, EnableWindow, SaveVault), so every
    // post-close assertion has to poll instead of sampling once.
    public static bool WaitListCount(IntPtr main, int expected, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            if (ListCount(main) == expected) return true;
            Thread.Sleep(50);
        }
        return ListCount(main) == expected;
    }

    public static bool WaitEnabled(IntPtr h, int ms)
    {
        var end = Environment.TickCount + ms;
        while (Environment.TickCount < end)
        {
            if (IsWindowEnabled(h)) return true;
            Thread.Sleep(50);
        }
        return IsWindowEnabled(h);
    }
}

static class Program
{
    static int failures = 0;
    static int checks = 0;
    static IntPtr main;
    static uint pid;

    static void Check(bool cond, string what)
    {
        checks++;
        if (!cond) { failures++; Console.WriteLine("  FAIL: " + what); }
        else Console.WriteLine("  ok:   " + what);
    }

    static void Command(int id)
    {
        // The main window is disabled while a modal dialog is up. Posting a
        // command before it is re-enabled would queue it behind the dialog.
        Ui.WaitEnabled(main, 5000);
        Ui.PostMessageW(main, Ui.WM_COMMAND, (IntPtr)id, IntPtr.Zero);
        Thread.Sleep(400);
    }

    // Drives the common Save/Open file dialog that a modal dialog has opened.
    // The Vista+ dialog nests its filename edit inside DirectUIHWND, so the
    // control has to be located by walking all descendants, not direct children.
    static void DriveFileDialog(string path, bool save)
    {
        IntPtr dlg = Ui.FileDialog(pid, 8000);
        if (dlg == IntPtr.Zero) { Console.WriteLine("  (file dialog never appeared)"); return; }

        // The Vista+ dialog's file name edit is id 1148. Id 1001 is the Address
        // band toolbar, so matching on 1001 silently typed into the wrong control.
        // The edit is created asynchronously, and the dialog seeds it with the
        // last used name after that, so wait for it and re-apply until it sticks.
        IntPtr ed = IntPtr.Zero;
        for (int attempt = 0; attempt < 12; attempt++)
        {
            if (ed == IntPtr.Zero)
            {
                ed = Ui.ById(dlg, 1148);
                if (ed == IntPtr.Zero) ed = Ui.ById(dlg, 1001);
                if (ed == IntPtr.Zero) ed = Ui.ByClass(dlg, "Edit");
            }
            if (ed != IntPtr.Zero)
            {
                Ui.SendMessageW(ed, Ui.WM_SETTEXT, IntPtr.Zero, path);
                Thread.Sleep(250);
                if (Ui.Text(ed) == path) break;
            }
            else
            {
                Thread.Sleep(250);
            }
        }

        var btn = Ui.ById(dlg, 1);               // IDOK / Save / Open
        if (btn != IntPtr.Zero) Ui.PostMessageW(btn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        else Ui.PostMessageW(dlg, Ui.WM_COMMAND, (IntPtr)1, IntPtr.Zero);

        // Dismiss an overwrite confirmation if one shows up.
        Thread.Sleep(600);
        var confirm = Ui.TopLevelOf(pid, "#32770");
        if (confirm != IntPtr.Zero && confirm != dlg)
        {
            var yes = Ui.ById(confirm, 6);       // IDYES
            if (yes != IntPtr.Zero) Ui.PostMessageW(yes, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        }
    }

    static int Main(string[] args)
    {
        string exe = args.Length > 0 ? args[0] :
            System.IO.Path.GetFullPath(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\bin\Release\MCSN Vault.exe"));

        var psi = new ProcessStartInfo(exe) { UseShellExecute = false };
        var proc = Process.Start(psi);
        pid = (uint)proc.Id;

        // Watchdog: never let a stuck modal loop hang the harness forever.
        var watchdog = new Thread(() =>
        {
            Thread.Sleep(180000);
            try { proc.Kill(); } catch { }
        });
        watchdog.IsBackground = true;
        watchdog.Start();

        main = Ui.WaitTopLevel("MCSN Vault v.03", 10000);
        if (main == IntPtr.Zero) { Console.WriteLine("main window not found"); try { proc.Kill(); } catch { } return 2; }
        Console.WriteLine("main window = 0x" + main.ToString("X") + "  pid=" + pid);
        Thread.Sleep(300);

        {
            IntPtr toolsMenu = Ui.GetSubMenu(Ui.GetMenu(main), 2);
            uint state = Ui.GetMenuState(toolsMenu, (uint)Ui.IDM_CHANGE_MASTER_PASSWORD, 0);
            Check((state & 0x0003) != 0, "Change Master Password is disabled when no vault is open (state=0x" + state.ToString("X") + ")");
        }

        // ---- 0. About dialog branding ----------------------------------
        Console.WriteLine("[About dialog]");
        Command(104); // IDM_ABOUT
        var about = Ui.WaitTopLevel("MCSN Vault", 3000);
        Check(about != IntPtr.Zero, "About dialog opens");
        if (about != IntPtr.Zero)
        {
            string aboutText = "";
            foreach (var ch in Ui.Children(about))
                if (Ui.Cls(ch) == "Static") aboutText += Ui.Text(ch) + " ";
            Check(aboutText.Contains("MCSN Vault v.03"), "About dialog displays 'MCSN Vault v.03' (got '" + aboutText + "')");
            var okBtn = Ui.ByClass(about, "Button");
            if (okBtn != IntPtr.Zero) Ui.SendMessageW(okBtn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            Ui.WaitGone(about, 2000);
        }

        // ---- 1. Password Generator -------------------------------------
        Console.WriteLine("[Generate Password dialog]");
        Command(Ui.IDM_GENERATE_PW);
        var gen = Ui.WaitTopLevel("Generate Password", 3000);
        Check(gen != IntPtr.Zero, "dialog opens");
        if (gen != IntPtr.Zero)
        {
            Check(!Ui.IsWindowEnabled(main), "owner is disabled (modal)");

            string first = Ui.Text(Ui.ById(gen, Ui.IDC_GEN_RESULT));
            Check(first.Length > 0, "a password is generated immediately (len=" + first.Length + ")");

            string strength = Ui.Text(Ui.ById(gen, Ui.IDC_GEN_STRENGTH));
            Check(strength.Length > 0, "strength label populated: " + strength);

            // Toggle a checkbox -> live regeneration
            var cb = Ui.ById(gen, Ui.IDC_GEN_SYMBOLS);
            Ui.SendMessageW(cb, Ui.BM_SETCHECK, (IntPtr)0, IntPtr.Zero);
            Ui.SendMessageW(gen, Ui.WM_COMMAND, (IntPtr)((0 << 16) | Ui.IDC_GEN_SYMBOLS), cb);
            Thread.Sleep(300);
            string second = Ui.Text(Ui.ById(gen, Ui.IDC_GEN_RESULT));
            Check(second.Length > 0 && second != first, "regenerates when options change");

            // Regenerate button
            Ui.Click(gen, Ui.IDC_GEN_REGENERATE);
            Thread.Sleep(300);
            string third = Ui.Text(Ui.ById(gen, Ui.IDC_GEN_RESULT));
            Check(third.Length > 0 && third != second, "Regenerate button produces a new password");

            // Length edit
            Ui.SetText(gen, Ui.IDC_GEN_LENGTH, "40");
            Ui.NotifyEdit(gen, Ui.IDC_GEN_LENGTH);
            Thread.Sleep(300);
            string longPw = Ui.Text(Ui.ById(gen, Ui.IDC_GEN_RESULT));
            Check(longPw.Length == 40, "length edit applies (len=" + longPw.Length + ")");

            // Cancel must close
            Ui.Click(gen, Ui.IDCANCEL);
            Check(Ui.WaitGone(gen, 2000), "Cancel closes the dialog");
            Check(Ui.WaitEnabled(main, 3000), "owner re-enabled after close");
        }

        // ---- 2. Settings ----------------------------------------------
        Console.WriteLine("[Settings dialog]");
        Command(Ui.IDM_SETTINGS);
        var set = Ui.WaitTopLevel("Settings", 3000);
        Check(set != IntPtr.Zero, "dialog opens");
        if (set != IntPtr.Zero)
        {
            Ui.Click(set, Ui.IDOK);
            Check(Ui.WaitGone(set, 2000), "OK closes the dialog");
            Check(Ui.WaitEnabled(main, 3000), "owner re-enabled after OK");
        }

        Command(Ui.IDM_SETTINGS);
        set = Ui.WaitTopLevel("Settings", 3000);
        if (set != IntPtr.Zero)
        {
            Ui.Click(set, Ui.IDCANCEL);
            Check(Ui.WaitGone(set, 2000), "Cancel closes the dialog");
        }

        // ---- 3. Create Vault ------------------------------------------
        Console.WriteLine("[Create Vault dialog]");
        string vaultPath = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(), "mcsn_ui_test.mcsnv");
        if (System.IO.File.Exists(vaultPath)) System.IO.File.Delete(vaultPath);

        Command(Ui.IDM_NEW_VAULT);
        var cv = Ui.WaitTopLevel("Create Vault", 3000);
        Check(cv != IntPtr.Zero, "dialog opens");
        if (cv != IntPtr.Zero)
        {
            // Verify passwords shorter than 12 characters are rejected.
            Ui.SetText(cv, Ui.IDC_VAULT_NAME, "UI Test Vault");
            Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD, "short-pw-11");
            Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD_CONFIRM, "short-pw-11");
            Ui.ClickAsync(cv, Ui.IDOK);
            var shortMsg = Ui.WaitMessageBox(pid, cv, "Create Vault", 3000);
            Check(shortMsg != IntPtr.Zero, "Create Vault rejects 11-char password with warning");
            if (shortMsg != IntPtr.Zero)
            {
                string msgText = "";
                foreach (var ch in Ui.Children(shortMsg))
                    if (Ui.Cls(ch) == "Static") msgText += Ui.Text(ch) + " ";
                Check(msgText.Contains("12 characters"), "warning states 12-character minimum");
                var okBtn = Ui.ByClass(shortMsg, "Button");
                if (okBtn != IntPtr.Zero) Ui.SendMessageW(okBtn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Ui.WaitGone(shortMsg, 2000);
            }
            Check(!System.IO.File.Exists(vaultPath), "short password did not create a vault file");

            Ui.SetText(cv, Ui.IDC_VAULT_NAME, "UI Test Vault");
            Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD, "master-password-123");
            Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD_CONFIRM, "master-password-123");

            var driver = new Thread(() => DriveFileDialog(vaultPath, true));
            driver.IsBackground = true;
            driver.Start();

            Ui.Click(cv, Ui.IDOK); // Create
            driver.Join(12000);

            Check(Ui.WaitGone(cv, 8000), "Create closes the dialog");
            Check(System.IO.File.Exists(vaultPath), "vault file written to disk");
            if (System.IO.File.Exists(vaultPath))
                Check(new System.IO.FileInfo(vaultPath).Length > 80, "vault file has a header + payload");
        }

        // ---- 4. Add Entry ----------------------------------------------
        Console.WriteLine("[Add Entry dialog]");
        {
            IntPtr toolsMenu = Ui.GetSubMenu(Ui.GetMenu(main), 2);
            uint state = Ui.GetMenuState(toolsMenu, (uint)Ui.IDM_CHANGE_MASTER_PASSWORD, 0);
            Check(state != 0xFFFFFFFF && (state & 0x0003) == 0,
                "Change Master Password is enabled when vault is open (state=0x" + state.ToString("X") + ")");
        }
        Ui.SelectTab(main, 1);
        Command(Ui.IDM_ADD_ENTRY);
        var ae = Ui.WaitTopLevel("Add Password", 3000);
        Check(ae != IntPtr.Zero, "dialog opens");
        if (ae != IntPtr.Zero)
        {
            Check(Ui.ById(ae, Ui.IDC_ENTRY_LAST_UPDATED) != IntPtr.Zero, "Add Password has Last Updated field");
            Ui.SetText(ae, Ui.IDC_ENTRY_TITLE, "Automated Entry");
            Ui.SetText(ae, Ui.IDC_ENTRY_USERNAME, "tester");
            Ui.SetText(ae, Ui.IDC_ENTRY_PASSWORD, "p@ssw0rd!");
            Ui.SetText(ae, Ui.IDC_ENTRY_NOTES, new string('n', 2000)); // long note
            Ui.Click(ae, Ui.IDOK);
            Check(Ui.WaitGone(ae, 3000), "OK closes the dialog and saves the entry");
        }
        Check(Ui.WaitListCount(main, 1, 5000), "entry appears in the list (count=" + Ui.ListCount(main) + ")");
        Check(Ui.ListSubItemText(main, 0, 4).Length > 0, "Passwords tab Last Updated column populated");

        // ---- 4b. Tabs: Files / Passwords / Notes -----------------------
        Console.WriteLine("[Tabs]");
        Check(Ui.TabCount(main) == 4, "four tabs exist (count=" + Ui.TabCount(main) + ")");
        Check(Ui.TabText(main, 0) == "Files", "tab 0 is 'Files' (got '" + Ui.TabText(main, 0) + "')");
        Check(Ui.TabText(main, 1) == "Passwords", "tab 1 is 'Passwords' (got '" + Ui.TabText(main, 1) + "')");
        Check(Ui.TabText(main, 2) == "Notes", "tab 2 is 'Notes' (got '" + Ui.TabText(main, 2) + "')");
        Check(Ui.TabText(main, 3) == "Credit Cards", "tab 3 is 'Credit Cards' (got '" + Ui.TabText(main, 3) + "')");
        Check(Ui.TabSelected(main) == 1, "Passwords tab is active after adding an entry (sel=" + Ui.TabSelected(main) + ")");

        // Notes tab: empty, then add a note through the Entries menu.
        Ui.SelectTab(main, 2);
        Check(Ui.TabSelected(main) == 2, "clicking Notes selects it");
        Check(Ui.WaitListCount(main, 0, 3000), "Notes tab hides password entries (count=" + Ui.ListCount(main) + ")");
        {
            IntPtr entriesMenu = Ui.GetSubMenu(Ui.GetMenu(main), 1);
            var addText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_ADD_ENTRY, addText, 128, 0);
            Check(addText.ToString().Contains("Add Note"),
                "Notes Entries menu has Add Note (got '" + addText + "')");
        }

        Command(Ui.IDM_ADD_ENTRY);
        var an = Ui.WaitTopLevel("Add Note", 3000);
        Check(an != IntPtr.Zero, "Add Note opens from the Notes tab");
        if (an != IntPtr.Zero)
        {
            Check(Ui.ById(an, Ui.IDC_ENTRY_USERNAME) == IntPtr.Zero, "note dialog has no Username field");
            Check(Ui.ById(an, Ui.IDC_ENTRY_PASSWORD) == IntPtr.Zero, "note dialog has no Password field");
            Check(Ui.ById(an, Ui.IDC_ENTRY_LAST_UPDATED) != IntPtr.Zero, "Add Note has Last Updated field");
            Ui.SetText(an, Ui.IDC_ENTRY_TITLE, "Automated Note");
            Ui.SetText(an, Ui.IDC_ENTRY_NOTES, "note body");
            Ui.SendMessageW(Ui.ById(an, Ui.IDC_ENTRY_NOTES), (uint)0x0100, (IntPtr)0x0D, IntPtr.Zero);
            Ui.SendMessageW(Ui.ById(an, Ui.IDC_ENTRY_NOTES), (uint)0x0102, (IntPtr)0x0D, IntPtr.Zero);
            Ui.SendMessageW(Ui.ById(an, Ui.IDC_ENTRY_NOTES), (uint)0x0101, (IntPtr)0x0D, IntPtr.Zero);
            Check(Ui.Text(Ui.ById(an, Ui.IDC_ENTRY_NOTES)).Contains("\r\n"), "Enter inserts a new line in the note description");
            Ui.Click(an, Ui.IDOK);
            Check(Ui.WaitGone(an, 3000), "note dialog closes");
        }
        Check(Ui.WaitListCount(main, 1, 5000), "note appears on the Notes tab (count=" + Ui.ListCount(main) + ")");
        Check(Ui.ListSubItemText(main, 0, 3).Length > 0, "Notes tab Last Updated column populated");

        Ui.SelectTab(main, 1);
        Check(Ui.WaitListCount(main, 1, 3000), "Passwords tab still shows only the password entry (count=" + Ui.ListCount(main) + ")");

        // ---- 4b2. Credit Cards tab -------------------------------------
        Console.WriteLine("[Credit Cards tab]");
        Ui.SelectTab(main, 3);
        Check(Ui.TabSelected(main) == 3, "clicking Credit Cards selects it");
        Check(Ui.WaitListCount(main, 0, 3000), "Credit Cards tab starts empty (count=" + Ui.ListCount(main) + ")");
        {
            IntPtr entriesMenu = Ui.GetSubMenu(Ui.GetMenu(main), 1);
            var addText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_ADD_ENTRY, addText, 128, 0);
            Check(addText.ToString().Contains("Add Credit Card"),
                "Credit Cards Entries menu has Add Credit Card (got '" + addText + "')");
            var editText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_EDIT_ENTRY, editText, 128, 0);
            Check(editText.ToString().Contains("Edit Credit Card"),
                "Credit Cards Entries menu has Edit Credit Card (got '" + editText + "')");
            var delText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_DELETE_ENTRY, delText, 128, 0);
            Check(delText.ToString().Contains("Delete Credit Card"),
                "Credit Cards Entries menu has Delete Credit Card (got '" + delText + "')");
            var searchText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_SEARCH, searchText, 128, 0);
            Check(searchText.ToString().Contains("Search"),
                "Credit Cards Entries menu has Search (got '" + searchText + "')");
        }

        Command(Ui.IDM_ADD_ENTRY);
        var ac = Ui.WaitTopLevel("Add Credit Card", 3000);
        Check(ac != IntPtr.Zero, "Add Credit Card opens from the Entries menu");
        if (ac != IntPtr.Zero)
        {
            Check(Ui.ById(ac, Ui.IDC_CARD_NUMBER) != IntPtr.Zero, "card dialog has Card Number field");
            Check(Ui.ById(ac, Ui.IDC_CARD_HOLDER) != IntPtr.Zero, "card dialog has Cardholder Name field");
            Check(Ui.ById(ac, Ui.IDC_CARD_EXPIRATION) != IntPtr.Zero, "card dialog has Expiration field");
            Check(Ui.ById(ac, Ui.IDC_CARD_CVV) != IntPtr.Zero, "card dialog has CVV field");
            Check(Ui.ById(ac, Ui.IDC_ENTRY_LAST_UPDATED) != IntPtr.Zero, "Add Credit Card has Last Updated field");
            Check(Ui.IsPasswordEdit(Ui.ById(ac, Ui.IDC_CARD_NUMBER)), "card number is masked in add mode");
            Check(Ui.IsPasswordEdit(Ui.ById(ac, Ui.IDC_CARD_EXPIRATION)), "expiration is masked in add mode");
            Check(Ui.IsPasswordEdit(Ui.ById(ac, Ui.IDC_CARD_CVV)), "CVV is masked in add mode");
            Ui.SetText(ac, Ui.IDC_ENTRY_TITLE, "Automated Card");
            Ui.SetText(ac, Ui.IDC_CARD_NUMBER, "4111111111111111");
            Ui.SetText(ac, Ui.IDC_CARD_HOLDER, "Jane Tester");
            Ui.SetText(ac, Ui.IDC_CARD_EXPIRATION, "12/29");
            Ui.SetText(ac, Ui.IDC_CARD_CVV, "123");
            Ui.Click(ac, Ui.IDOK);
            Check(Ui.WaitGone(ac, 3000), "card dialog closes");
        }
        Check(Ui.WaitListCount(main, 1, 5000), "card appears on the Credit Cards tab (count=" + Ui.ListCount(main) + ")");
        string colHolder = Ui.ListSubItemText(main, 0, 1);
        string colExp = Ui.ListSubItemText(main, 0, 2);
        Check(colHolder == "J\u2022\u2022\u2022 T\u2022\u2022\u2022\u2022\u2022", "list column masks cardholder name (got '" + colHolder + "')");
        Check(colExp == "\u2022\u2022/\u2022\u2022", "list column masks expiration (got '" + colExp + "')");
        Check(Ui.ListSubItemText(main, 0, 4).Length > 0, "Credit Cards tab Last Updated column populated");

        // Double-click opens the read-only view with masked fields and Copy buttons.
        Ui.SelectRow(main, 0);
        Ui.DoubleClickRow(main, 0);
        var cardView = Ui.WaitTopLevel("Automated Card", 5000);
        Check(cardView != IntPtr.Zero, "double-click opens the credit card in view mode");
        if (cardView != IntPtr.Zero)
        {
            Check(Ui.Text(Ui.ById(cardView, Ui.IDC_ENTRY_LAST_UPDATED)).Length > 0, "View Credit Card shows Last Updated timestamp");
            Check(Ui.Text(Ui.ById(cardView, Ui.IDC_CARD_NUMBER)) == "\u2022\u2022\u2022\u2022 1111", "view masks the card number to last 4 digits");
            Check(Ui.Text(Ui.ById(cardView, Ui.IDC_CARD_HOLDER)) == "J\u2022\u2022\u2022 T\u2022\u2022\u2022\u2022\u2022", "view masks the cardholder name");
            // Masked edits do not return their text across processes, so the
            // values are verified through the Copy buttons.
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_EXP, "View Credit Card") == "12/29", "Copy next to Expiration copies the expiration");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_CVV, "View Credit Card") == "123", "Copy next to CVV copies the CVV");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_NUMBER, "View Credit Card") == "4111111111111111", "Copy next to Card Number copies the number");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_HOLDER, "View Credit Card") == "Jane Tester", "Copy next to Cardholder Name copies the name");
            Check(Ui.IsPasswordEdit(Ui.ById(cardView, Ui.IDC_CARD_EXPIRATION)), "expiration is masked in view mode");
            Check(Ui.IsPasswordEdit(Ui.ById(cardView, Ui.IDC_CARD_CVV)), "CVV is masked in view mode");
            Check(Ui.ById(cardView, Ui.IDC_CARD_COPY_NUMBER) != IntPtr.Zero, "Copy button next to Card Number");
            Check(Ui.ById(cardView, Ui.IDC_CARD_COPY_HOLDER) != IntPtr.Zero, "Copy button next to Cardholder Name");
            Check(Ui.ById(cardView, Ui.IDC_CARD_COPY_EXP) != IntPtr.Zero, "Copy button next to Expiration");
            Check(Ui.ById(cardView, Ui.IDC_CARD_COPY_CVV) != IntPtr.Zero, "Copy button next to CVV");
            Ui.Click(cardView, Ui.IDOK);
            Check(Ui.WaitGone(cardView, 3000), "card viewer closes");
        }

        // Edit through the Entries menu.
        Ui.SelectRow(main, 0);
        Command(Ui.IDM_EDIT_ENTRY);
        var ec = Ui.WaitTopLevel("Edit Credit Card", 3000);
        Check(ec != IntPtr.Zero, "Edit Credit Card opens from the Entries menu");
        if (ec != IntPtr.Zero)
        {
            Check(Ui.IsPasswordEdit(Ui.ById(ec, Ui.IDC_CARD_NUMBER)), "card number is masked in edit mode");
            Check(Ui.IsPasswordEdit(Ui.ById(ec, Ui.IDC_CARD_EXPIRATION)), "expiration is masked in edit mode");
            Check(Ui.IsPasswordEdit(Ui.ById(ec, Ui.IDC_CARD_CVV)), "CVV is masked in edit mode");
            Check((int)Ui.SendMessageW(Ui.ById(ec, Ui.IDC_CARD_NUMBER), 0x000E, IntPtr.Zero, IntPtr.Zero) == 0, "card number is not prefilled in edit mode");
            Check((int)Ui.SendMessageW(Ui.ById(ec, Ui.IDC_CARD_EXPIRATION), 0x000E, IntPtr.Zero, IntPtr.Zero) == 0, "expiration is not prefilled in edit mode");
            Check((int)Ui.SendMessageW(Ui.ById(ec, Ui.IDC_CARD_CVV), 0x000E, IntPtr.Zero, IntPtr.Zero) == 0, "CVV is not prefilled in edit mode");
            Check(Ui.Text(Ui.ById(ec, Ui.IDC_CARD_HOLDER)) == "Jane Tester", "edit dialog is prefilled with the cardholder name");
            Check(Ui.Text(Ui.ById(ec, Ui.IDC_ENTRY_LAST_UPDATED)).Length > 0, "Edit Credit Card shows Last Updated timestamp");
            Ui.SetText(ec, Ui.IDC_CARD_HOLDER, "Jane Updated");
            Ui.Click(ec, Ui.IDOK);
            Check(Ui.WaitGone(ec, 3000), "edit dialog closes");
        }
        Thread.Sleep(300);
        string colHolderUpdated = Ui.ListSubItemText(main, 0, 1);
        Check(colHolderUpdated == "J\u2022\u2022\u2022 U\u2022\u2022\u2022\u2022\u2022\u2022", "list column masks updated cardholder name (got '" + colHolderUpdated + "')");
        Ui.SelectRow(main, 0);
        Ui.DoubleClickRow(main, 0);
        cardView = Ui.WaitTopLevel("Automated Card", 5000);
        Check(cardView != IntPtr.Zero, "edited card reopens in view mode");
        if (cardView != IntPtr.Zero)
        {
            Check(Ui.Text(Ui.ById(cardView, Ui.IDC_CARD_HOLDER)) == "J\u2022\u2022\u2022 U\u2022\u2022\u2022\u2022\u2022\u2022", "edit saved the cardholder name");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_HOLDER, "View Credit Card") == "Jane Updated", "Copy next to Cardholder Name copies the updated name");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_NUMBER, "View Credit Card") == "4111111111111111", "blank Card Number on edit keeps existing number");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_EXP, "View Credit Card") == "12/29", "blank Expiration on edit keeps existing expiration");
            Check(Ui.CopyAndRead(cardView, Ui.IDC_CARD_COPY_CVV, "View Credit Card") == "123", "blank CVV on edit keeps existing CVV");
            Ui.Click(cardView, Ui.IDOK);
            Ui.WaitGone(cardView, 3000);
        }

        // Search on the Credit Cards tab.
        Command(Ui.IDM_SEARCH);
        var csr = Ui.WaitTopLevel("Search", 3000);
        Check(csr != IntPtr.Zero, "Search opens on the Credit Cards tab");
        if (csr != IntPtr.Zero)
        {
            Ui.SetText(csr, Ui.IDC_SEARCH_BOX, "Jane Updated");
            Ui.Click(csr, Ui.IDOK);
            Check(Ui.WaitGone(csr, 2000), "card search closes");
            Check(Ui.WaitListCount(main, 1, 3000), "search matches the cardholder name (count=" + Ui.ListCount(main) + ")");
        }
        Command(Ui.IDM_SEARCH);
        csr = Ui.WaitTopLevel("Search", 3000);
        if (csr != IntPtr.Zero)
        {
            Ui.SetText(csr, Ui.IDC_SEARCH_BOX, "zzz-no-such-card");
            Ui.Click(csr, Ui.IDOK);
            Ui.WaitGone(csr, 2000);
            Check(Ui.WaitListCount(main, 0, 3000), "non-matching card search filters everything out (count=" + Ui.ListCount(main) + ")");
        }
        Command(Ui.IDM_SEARCH);
        csr = Ui.WaitTopLevel("Search", 3000);
        if (csr != IntPtr.Zero)
        {
            Ui.Click(csr, Ui.IDCANCEL);
            Ui.WaitGone(csr, 2000);
            Check(Ui.WaitListCount(main, 1, 3000), "Clear restores the card list (count=" + Ui.ListCount(main) + ")");
        }

        // Delete through the Entries menu.
        Ui.SelectRow(main, 0);
        Command(Ui.IDM_DELETE_ENTRY);
        var cardConfirm = Ui.WaitTopLevelOf(pid, "#32770", 3000);
        Check(cardConfirm != IntPtr.Zero, "card delete asks for confirmation");
        if (cardConfirm != IntPtr.Zero)
        {
            var ok = Ui.ById(cardConfirm, Ui.IDOK);
            if (ok == IntPtr.Zero) ok = Ui.ById(cardConfirm, 6);
            if (ok != IntPtr.Zero) Ui.PostMessageW(ok, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        }
        Check(Ui.WaitListCount(main, 0, 5000), "deleted card disappears (count=" + Ui.ListCount(main) + ")");

        Ui.SelectTab(main, 1);
        Check(Ui.WaitListCount(main, 1, 3000), "Passwords tab unaffected by card deletion (count=" + Ui.ListCount(main) + ")");

        // ---- 4c. Files tab: upload / export / delete -------------------
        Console.WriteLine("[Files tab]");
        Ui.SelectTab(main, 0);
        Check(Ui.TabSelected(main) == 0, "clicking Files selects it");
        Check(Ui.WaitListCount(main, 0, 3000), "Files tab starts empty (count=" + Ui.ListCount(main) + ")");
        {
            IntPtr entriesMenu = Ui.GetSubMenu(Ui.GetMenu(main), 1);
            var uploadText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_UPLOAD_FILE, uploadText, 128, 0);
            Check(uploadText.ToString().Contains("Upload File"),
                "Files tab Entries menu has Upload File (got '" + uploadText + "')");
            var menuText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_EXPORT_FILE, menuText, 128, 0);
            Check(menuText.ToString().Contains("Export"),
                "Files tab Entries menu has Export (got '" + menuText + "')");
            var deleteText = new StringBuilder(128);
            Ui.GetMenuStringW(entriesMenu, Ui.IDM_DELETE_FILE, deleteText, 128, 0);
            Check(deleteText.ToString().Contains("Delete"),
                "Files tab Entries menu has Delete (got '" + deleteText + "')");
        }

        string uploadPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mcsn_ui_upload.txt");
        System.IO.File.WriteAllText(uploadPath, "hello from the files tab");

        var uploader = new Thread(() => DriveFileDialog(uploadPath, false));
        uploader.IsBackground = true;
        uploader.Start();
        Command(Ui.IDM_UPLOAD_FILE);
        uploader.Join(12000);
        Check(Ui.WaitListCount(main, 1, 8000), "uploaded file appears on the Files tab (count=" + Ui.ListCount(main) + ")");
        Check(Ui.ListSubItemText(main, 0, 3).Length > 0, "Files tab Date Modified column populated");
        Check(Ui.ListSubItemText(main, 0, 4).Length > 0, "Files tab Date Created column populated");

        string exportPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mcsn_ui_export.txt");
        if (System.IO.File.Exists(exportPath)) System.IO.File.Delete(exportPath);
        Ui.SelectRow(main, 0);
        var exporter = new Thread(() => DriveFileDialog(exportPath, true));
        exporter.IsBackground = true;
        exporter.Start();
        Command(Ui.IDM_EXPORT_FILE);
        exporter.Join(12000);
        Check(System.IO.File.Exists(exportPath), "Export File writes the decrypted file");
        if (System.IO.File.Exists(exportPath))
            Check(System.IO.File.ReadAllText(exportPath) == "hello from the files tab", "exported file has the original content");
        // ShowInfo titles its MessageBox "MCSN Vault"; matching the title avoids
        // picking up the common file dialog while it is still closing.
        var exportedInfo = Ui.WaitTopLevel("MCSN Vault", 5000);
        Check(exportedInfo != IntPtr.Zero, "Export File reports success");
        if (exportedInfo != IntPtr.Zero)
        {
            // A MessageBox OK button does not always carry IDOK, so click the
            // button control itself.
            var okBtn = Ui.ByClass(exportedInfo, "Button");
            if (okBtn != IntPtr.Zero) Ui.SendMessageW(okBtn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            Check(Ui.WaitGone(exportedInfo, 3000), "Export File message closes");
        }

        Ui.SelectRow(main, 0);
        Command(Ui.IDM_DELETE_FILE);
        var confirm = Ui.WaitTopLevelOf(pid, "#32770", 3000);
        Check(confirm != IntPtr.Zero, "delete asks for confirmation");
        if (confirm != IntPtr.Zero)
        {
            // The confirmation is MB_OKCANCEL, so the accept button is IDOK.
            var ok = Ui.ById(confirm, Ui.IDOK);
            if (ok == IntPtr.Zero) ok = Ui.ById(confirm, 6); // IDYES, if it ever changes
            if (ok != IntPtr.Zero) Ui.PostMessageW(ok, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        }
        Check(Ui.WaitListCount(main, 0, 5000), "deleted file disappears (count=" + Ui.ListCount(main) + ")");

        Ui.SelectTab(main, 1);
        Check(Ui.WaitListCount(main, 1, 3000), "Passwords tab unaffected by file deletion (count=" + Ui.ListCount(main) + ")");

        // ---- 5. Manage Categories --------------------------------------
        Console.WriteLine("[Manage Categories dialog]");
        Command(Ui.IDM_MANAGE_CATEGORIES);
        var mf = Ui.WaitTopLevel("Manage Categories", 3000);
        Check(mf != IntPtr.Zero, "dialog opens");
        if (mf != IntPtr.Zero)
        {
            // Add/Rename/Delete used to compare against stale literals (4002..4004)
            // instead of their control IDs, so the buttons silently did nothing.
            int before = Ui.ListBoxCount(mf, Ui.IDC_FOLDER_LIST);
            Ui.ClickAsync(mf, Ui.IDC_FOLDER_ADD);
            var prompt = Ui.WaitTopLevel("Add Category", 3000);
            Check(prompt != IntPtr.Zero, "Add opens the name prompt");
            if (prompt != IntPtr.Zero)
            {
                Ui.SetText(prompt, Ui.IDC_PROMPT_TEXT, "Automated Category");
                Ui.Click(prompt, Ui.IDOK);
                Check(Ui.WaitGone(prompt, 3000), "Add prompt closes");
            }
            Check(Ui.WaitListBoxCount(mf, Ui.IDC_FOLDER_LIST, before + 1, 3000),
                "Add appends a category (count=" + Ui.ListBoxCount(mf, Ui.IDC_FOLDER_LIST) + ")");

            int added = Ui.ListBoxCount(mf, Ui.IDC_FOLDER_LIST) - 1;
            if (added >= 0)
            {
                Check(Ui.WaitListBoxItem(mf, Ui.IDC_FOLDER_LIST, added, "Automated Category", 3000),
                    "added category is listed (name='" + Ui.ListBoxItem(mf, Ui.IDC_FOLDER_LIST, added) + "')");

                Ui.ListBoxSelect(mf, Ui.IDC_FOLDER_LIST, added);
                Ui.ClickAsync(mf, Ui.IDC_FOLDER_RENAME);
                var rename = Ui.WaitTopLevel("Rename Category", 3000);
                Check(rename != IntPtr.Zero, "Rename opens the name prompt");
                if (rename != IntPtr.Zero)
                {
                    Ui.SetText(rename, Ui.IDC_PROMPT_TEXT, "Renamed Category");
                    Ui.Click(rename, Ui.IDOK);
                    Check(Ui.WaitGone(rename, 3000), "Rename prompt closes");
                }
                Check(Ui.WaitListBoxItem(mf, Ui.IDC_FOLDER_LIST, added, "Renamed Category", 3000),
                    "Rename updates the category (name='" + Ui.ListBoxItem(mf, Ui.IDC_FOLDER_LIST, added) + "')");

                Ui.ListBoxSelect(mf, Ui.IDC_FOLDER_LIST, added);
                Ui.ClickAsync(mf, Ui.IDC_FOLDER_DELETE);
                var delConfirm = Ui.WaitTopLevel("Delete Category", 3000);
                Check(delConfirm != IntPtr.Zero, "Delete asks for confirmation");
                if (delConfirm != IntPtr.Zero)
                {
                    Ui.Click(delConfirm, Ui.IDYES);
                    Check(Ui.WaitGone(delConfirm, 3000), "Delete confirmation closes");
                }
                Check(Ui.WaitListBoxCount(mf, Ui.IDC_FOLDER_LIST, before, 3000),
                    "Delete removes the category (count=" + Ui.ListBoxCount(mf, Ui.IDC_FOLDER_LIST) + ")");
            }

            Ui.Click(mf, Ui.IDCANCEL);
            Check(Ui.WaitGone(mf, 2000), "Cancel closes the dialog");
        }

        // ---- 6. Search -------------------------------------------------
        Console.WriteLine("[Search dialog]");
        Command(Ui.IDM_SEARCH);
        var sr = Ui.WaitTopLevel("Search", 3000);
        Check(sr != IntPtr.Zero, "dialog opens");
        if (sr != IntPtr.Zero)
        {
            Ui.SetText(sr, Ui.IDC_SEARCH_BOX, "Automated");
            Ui.Click(sr, Ui.IDOK);
            Check(Ui.WaitGone(sr, 2000), "Search closes the dialog");
            Check(Ui.WaitListCount(main, 1, 3000), "matching search keeps the entry (count=" + Ui.ListCount(main) + ")");
        }

        Command(Ui.IDM_SEARCH);
        sr = Ui.WaitTopLevel("Search", 3000);
        if (sr != IntPtr.Zero)
        {
            Ui.SetText(sr, Ui.IDC_SEARCH_BOX, "zzz-no-such-entry");
            Console.WriteLine("  (search box now = '" + Ui.Text(Ui.ById(sr, Ui.IDC_SEARCH_BOX)) + "')");
            Ui.Click(sr, Ui.IDOK);
            Console.WriteLine("  (gone=" + Ui.WaitGone(sr, 2000) + " count=" + Ui.ListCount(main) + ")");
            Thread.Sleep(1000);
            Console.WriteLine("  (after 1s count=" + Ui.ListCount(main) + ")");
            Check(Ui.WaitListCount(main, 0, 3000), "non-matching search filters everything out (count=" + Ui.ListCount(main) + ")");
        }

        Command(Ui.IDM_SEARCH);
        sr = Ui.WaitTopLevel("Search", 3000);
        if (sr != IntPtr.Zero)
        {
            Ui.Click(sr, Ui.IDCANCEL); // Clear
            Ui.WaitGone(sr, 2000);
            Check(Ui.WaitListCount(main, 1, 3000), "Clear restores the full list (count=" + Ui.ListCount(main) + ")");
        }

        // ---- 7. Lock + reopen ------------------------------------------
        Console.WriteLine("[Lock / reopen]");
        Command(Ui.IDM_LOCK_VAULT);
        Thread.Sleep(500);
        Check(Ui.WaitListCount(main, 0, 3000), "locking clears the list (count=" + Ui.ListCount(main) + ")");
        {
            IntPtr toolsMenu = Ui.GetSubMenu(Ui.GetMenu(main), 2);
            uint state = Ui.GetMenuState(toolsMenu, (uint)Ui.IDM_CHANGE_MASTER_PASSWORD, 0);
            Check((state & 0x0003) != 0, "Change Master Password is disabled after lock (state=0x" + state.ToString("X") + ")");
        }

        Command(Ui.IDM_OPEN_VAULT);
        var ov = Ui.WaitTopLevel("Open Vault", 3000);
        Check(ov != IntPtr.Zero, "Open Vault dialog opens");
        if (ov != IntPtr.Zero)
        {
            // Browse must raise the common Open dialog and copy the chosen
            // path into the edit. The handler used to compare against a stale
            // literal (101), so the button silently did nothing.
            // The Open dialog uses OFN_FILEMUSTEXIST, so the probe file has to
            // exist or the dialog refuses to close.
            string picked = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(), "mcsn_ui_browse.mcsnv");
            System.IO.File.WriteAllBytes(picked, new byte[16]);
            var browseDriver = new Thread(() => DriveFileDialog(picked, false));
            browseDriver.IsBackground = true;
            browseDriver.Start();
            Thread.Sleep(300); // let the driver start polling first
            Ui.Click(ov, Ui.IDC_OPEN_BROWSE);
            browseDriver.Join(10000);
            Thread.Sleep(300);
            string browsePath = Ui.Text(Ui.ById(ov, Ui.IDC_OPEN_PATH));
            Check(browsePath == picked, "Browse fills the path field (path='" + browsePath + "')");

            Ui.SetText(ov, Ui.IDC_OPEN_PATH, vaultPath);
            Ui.SetText(ov, Ui.IDC_OPEN_PASSWORD, "wrong-password-123");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            Ui.ClickAsync(ov, Ui.IDOK);
            var failMsg = Ui.WaitMessageBox(pid, ov, "Open Vault", 8000);
            sw.Stop();
            Check(failMsg != IntPtr.Zero, "wrong password shows error dialog");
            Check(sw.ElapsedMilliseconds >= 450, "failed unlock is delayed (elapsed=" + sw.ElapsedMilliseconds + "ms)");
            if (failMsg != IntPtr.Zero)
            {
                string msgText = "";
                foreach (var ch in Ui.Children(failMsg))
                    if (Ui.Cls(ch) == "Static") msgText += Ui.Text(ch) + " ";
                Check(msgText.Contains("Failed attempts: 1"), "error dialog reports failed attempt count");
                var okBtn = Ui.ByClass(failMsg, "Button");
                if (okBtn != IntPtr.Zero) Ui.SendMessageW(okBtn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Ui.WaitGone(failMsg, 2000);
            }

            Ui.SetText(ov, Ui.IDC_OPEN_PATH, vaultPath);
            Ui.SetText(ov, Ui.IDC_OPEN_PASSWORD, "master-password-123");
            Ui.Click(ov, Ui.IDOK);
            Check(Ui.WaitGone(ov, 15000), "Open closes the dialog");
        }
        // Opening a vault lands on the Files tab, so switch to Passwords.
        Ui.SelectTab(main, 1);
        Check(Ui.WaitListCount(main, 1, 8000), "reopened vault restores the entry (count=" + Ui.ListCount(main) + ")");

        Console.WriteLine();
        Console.WriteLine(checks + " checks, " + failures + " failure(s)");

        try { proc.Kill(); } catch { }
        return failures == 0 ? 0 : 1;
    }
}




