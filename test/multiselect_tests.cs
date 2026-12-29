// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

static class MultiSelectTests
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, string lp);
    [DllImport("user32.dll")]
    static extern uint GetMenuState(IntPtr hMenu, uint uId, uint uFlags);
    [DllImport("kernel32.dll")]
    static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")]
    static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("user32.dll")]
    static extern bool GetKeyboardState(byte[] lpKeyState);
    [DllImport("user32.dll")]
    static extern bool SetKeyboardState(byte[] lpKeyState);

    const int GWL_STYLE = -16;
    const int LVS_SINGLESEL = 0x0004;
    const uint LVM_FIRST = 0x1000;
    const uint LVM_GETITEMRECT = LVM_FIRST + 14;
    const uint LVM_SETITEMSTATE = LVM_FIRST + 43;
    const uint LVM_GETITEMSTATE = LVM_FIRST + 44;
    const uint LVM_GETSELECTEDCOUNT = LVM_FIRST + 50;
    const uint LVIS_FOCUSED = 0x0001;
    const uint LVIS_SELECTED = 0x0002;
    const uint WM_INITMENUPOPUP = 0x0117;
    const uint WM_KEYDOWN = 0x0100;
    const uint WM_LBUTTONDBLCLK = 0x0203;
    const uint MF_BYCOMMAND = 0x0000;
    const uint MF_GRAYED = 0x0001;
    const uint MF_DISABLED = 0x0002;
    const int VK_CONTROL = 0x11;
    const int VK_UP = 0x26;
    const int VK_DOWN = 0x28;

    const int IDM_NEW_VAULT = 1001;
    const int IDM_ADD_ENTRY = 204;
    const int IDM_EDIT_ENTRY = 207;
    const int IDM_DELETE_ENTRY = 208;
    const int IDM_UPLOAD_FILE = 3003;
    const int IDM_ADD_FOLDER = 3005;
    const int IDM_DELETE_FILE = 3006;
    const int IDM_EXPORT_FILE = 3010;
    const int IDM_COPY_FILE = 3011;
    const int IDM_CUT_FILE = 3012;
    const int IDM_PASTE_FILE = 3013;
    const int IDM_SELECT_ALL = 3014;
    const int IDC_BTN_UP = 1907;

    const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_RELEASE = 0x8000, PAGE_READWRITE = 0x04;
    const uint PROCESS_VM_OPERATION = 0x0008, PROCESS_VM_WRITE = 0x0020, PROCESS_VM_READ = 0x0010;

    static int checks = 0, failures = 0;
    static IntPtr main;
    static uint pid;

    static void Check(bool cond, string what)
    {
        checks++;
        if (!cond) { failures++; Console.WriteLine("  FAIL: " + what); }
        else Console.WriteLine("  ok:   " + what);
    }

    static IntPtr Lv() { return Ui.ByClass(main, "SysListView32"); }
    static int SelCount() { return (int)Ui.SendMessageW(Lv(), LVM_GETSELECTEDCOUNT, IntPtr.Zero, IntPtr.Zero); }
    static bool IsSel(int r) { return ((int)Ui.SendMessageW(Lv(), LVM_GETITEMSTATE, (IntPtr)r, (IntPtr)LVIS_SELECTED) & (int)LVIS_SELECTED) != 0; }

    static void SetState(int row, uint state, uint mask)
    {
        IntPtr proc = Ui.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, false, pid);
        IntPtr remote = Ui.VirtualAllocEx(proc, IntPtr.Zero, (IntPtr)88, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        try
        {
            byte[] buf = new byte[88];
            BitConverter.GetBytes(state).CopyTo(buf, 12);
            BitConverter.GetBytes(mask).CopyTo(buf, 16);
            IntPtr w;
            Ui.WriteProcessMemory(proc, remote, buf, (IntPtr)88, out w);
            Ui.SendMessageW(Lv(), LVM_SETITEMSTATE, (IntPtr)row, remote);
        }
        finally
        {
            Ui.VirtualFreeEx(proc, remote, IntPtr.Zero, MEM_RELEASE);
            Ui.CloseHandle(proc);
        }
    }

    static void ClearSel() { SetState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED); }
    static void SelRow(int r, bool focus) { SetState(r, LVIS_SELECTED | (focus ? LVIS_FOCUSED : 0), LVIS_SELECTED | (focus ? LVIS_FOCUSED : 0)); }

    static void Cmd(int id)
    {
        Ui.WaitEnabled(main, 5000);
        Ui.PostMessageW(main, Ui.WM_COMMAND, (IntPtr)id, IntPtr.Zero);
        Thread.Sleep(300);
    }

    static void InitEntriesMenu()
    {
        IntPtr entries = Ui.GetSubMenu(Ui.GetMenu(main), 1);
        Ui.SendMessageW(main, WM_INITMENUPOPUP, entries, (IntPtr)1);
    }

    static string MenuText(int id)
    {
        IntPtr entries = Ui.GetSubMenu(Ui.GetMenu(main), 1);
        var sb = new StringBuilder(256);
        Ui.GetMenuStringW(entries, (uint)id, sb, sb.Capacity, MF_BYCOMMAND);
        return sb.ToString();
    }

    static bool MenuGrayed(int id)
    {
        IntPtr entries = Ui.GetSubMenu(Ui.GetMenu(main), 1);
        return (GetMenuState(entries, (uint)id, MF_BYCOMMAND) & (MF_GRAYED | MF_DISABLED)) != 0;
    }

    static void DriveFileDlg(string path)
    {
        IntPtr dlg = Ui.FileDialog(pid, 8000);
        if (dlg == IntPtr.Zero) throw new Exception("file dialog timeout");
        IntPtr ed = IntPtr.Zero;
        for (int i = 0; i < 15; i++)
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
                Thread.Sleep(150);
                if (Ui.Text(ed) == path) break;
            }
            Thread.Sleep(150);
        }
        Ui.PostMessageW(Ui.ById(dlg, 1), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        Ui.WaitGone(dlg, 8000);
        Thread.Sleep(250);
    }

    static void DriveFolderDlg(string path)
    {
        IntPtr dlg = Ui.WaitTopLevelOf(pid, "#32770", 8000);
        if (dlg == IntPtr.Zero) throw new Exception("folder dialog timeout");
        IntPtr ed = Ui.WaitById(dlg, 14148, 2000);
        if (ed == IntPtr.Zero) ed = Ui.ByClass(dlg, "Edit");
        if (ed == IntPtr.Zero) throw new Exception("folder edit not found");
        Thread.Sleep(500);
        for (int i = 0; i < 10; i++)
        {
            Ui.SendMessageW(ed, Ui.WM_SETTEXT, IntPtr.Zero, path);
            Thread.Sleep(150);
            if (Ui.Text(ed) == path) break;
        }
        IntPtr okBtn = Ui.ById(dlg, 1);
        Console.WriteLine("  [dbg] folder dlg text='" + Ui.Text(dlg) + "' ed='" + Ui.Text(ed) + "' ok=" + okBtn);
        Ui.PostMessageW(okBtn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        if (!Ui.WaitGone(dlg, 5000))
        {
            Console.WriteLine("  [dbg] folder dlg did NOT close; cancelling");
            Ui.PostMessageW(Ui.ById(dlg, 2), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            Ui.WaitGone(dlg, 3000);
        }
        Thread.Sleep(350);
    }

    static string DismissMb(string title)
    {
        IntPtr mb = Ui.WaitMessageBox(pid, IntPtr.Zero, title, 5000);
        if (mb == IntPtr.Zero) return null;
        IntPtr st = Ui.ById(mb, 65535);
        string text = st != IntPtr.Zero ? Ui.Text(st) : "";
        IntPtr btn = Ui.ById(mb, 1);
        if (btn == IntPtr.Zero) btn = Ui.ById(mb, 6);
        Ui.PostMessageW(btn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        Ui.WaitGone(mb, 5000);
        Thread.Sleep(200);
        return text;
    }

    static int RowOf(string name)
    {
        int n = Ui.ListCount(main);
        for (int r = 0; r < n; r++)
            if (Ui.ListSubItemText(main, r, 0) == name) return r;
        return -1;
    }

    static void DblClickRow(int row)
    {
        IntPtr proc = Ui.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, false, pid);
        IntPtr remote = Ui.VirtualAllocEx(proc, IntPtr.Zero, (IntPtr)16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        try
        {
            byte[] rect = new byte[16];
            IntPtr w, r;
            Ui.WriteProcessMemory(proc, remote, rect, (IntPtr)16, out w);
            Ui.SendMessageW(Lv(), LVM_GETITEMRECT, (IntPtr)row, remote);
            Ui.ReadProcessMemory(proc, remote, rect, (IntPtr)16, out r);
            int x = BitConverter.ToInt32(rect, 0) + 12;
            int y = BitConverter.ToInt32(rect, 4) + 6;
            Ui.PostMessageW(Lv(), WM_LBUTTONDBLCLK, IntPtr.Zero, (IntPtr)((y << 16) | (x & 0xFFFF)));
            Thread.Sleep(400);
        }
        finally
        {
            Ui.VirtualFreeEx(proc, remote, IntPtr.Zero, MEM_RELEASE);
            Ui.CloseHandle(proc);
        }
    }

    static void Main()
    {
        string exe = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\bin\Release\MCSN Vault.exe"));
        string tmp = Path.Combine(Path.GetTempPath(), "mcsn_ms_" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(tmp);
        string vault = Path.Combine(tmp, "ms.mcsnv");
        string f1 = Path.Combine(tmp, "alpha.txt");
        string f2 = Path.Combine(tmp, "bravo.txt");
        string f3 = Path.Combine(tmp, "charlie.txt");
        File.WriteAllText(f1, "content-alpha");
        File.WriteAllText(f2, "content-bravo");
        File.WriteAllText(f3, "content-charlie");
        string folderA = Path.Combine(tmp, "FolderA");
        Directory.CreateDirectory(Path.Combine(folderA, "SubEmpty"));
        File.WriteAllText(Path.Combine(folderA, "inside.txt"), "inside-content");
        string exportDir = Path.Combine(tmp, "exported");
        Directory.CreateDirectory(exportDir);

        Process p = Process.Start(exe);
        try
        {
            for (int i = 0; i < 40 && main == IntPtr.Zero; i++)
            {
                Thread.Sleep(150);
                main = Ui.FindWindowW("MCSNPasswordsWindow", null);
            }
            Ui.GetWindowThreadProcessId(main, out pid);

            int style = Ui.GetWindowLongW(Lv(), GWL_STYLE);
            Check((style & LVS_SINGLESEL) == 0, "LVS_SINGLESEL removed (style=0x" + style.ToString("X") + ")");

            // Create vault (matches ui_tests.cs: name + Save As dialog)
            Cmd(IDM_NEW_VAULT);
            IntPtr cv = Ui.WaitTopLevel("Create Vault", 5000);
            SendMessageW(Ui.ById(cv, 1100), Ui.WM_SETTEXT, IntPtr.Zero, "MS Test Vault");
            SendMessageW(Ui.ById(cv, 1101), Ui.WM_SETTEXT, IntPtr.Zero, "StrongPass!1234");
            SendMessageW(Ui.ById(cv, 1102), Ui.WM_SETTEXT, IntPtr.Zero, "StrongPass!1234");
            var cvDriver = new Thread(() => DriveFileDlg(vault));
            cvDriver.IsBackground = true;
            cvDriver.Start();
            Ui.PostMessageW(Ui.ById(cv, 1), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            cvDriver.Join(12000);
            Ui.WaitGone(cv, 10000);
            Thread.Sleep(300);

            // --- Passwords ---
            Console.WriteLine("[Passwords]");
            Ui.SelectTab(main, 1);
            Thread.Sleep(300);
            foreach (string t in new[] { "PW1", "PW2", "PW3" })
            {
                Cmd(IDM_ADD_ENTRY);
                IntPtr d = Ui.WaitTopLevel("Add Password", 5000);
                if (d == IntPtr.Zero)
                {
                    Console.WriteLine("  [dbg] Add Password dialog not found for " + t + "; trying WaitTopLevelOf");
                    d = Ui.WaitTopLevelOf(pid, "#32770", 1000);
                    Console.WriteLine("  [dbg] found dlg='" + Ui.Text(d) + "'");
                    continue;
                }
                SendMessageW(Ui.ById(d, 1301), Ui.WM_SETTEXT, IntPtr.Zero, t);
                SendMessageW(Ui.ById(d, 1302), Ui.WM_SETTEXT, IntPtr.Zero, "u_" + t);
                SendMessageW(Ui.ById(d, 1303), Ui.WM_SETTEXT, IntPtr.Zero, "p_" + t);
                Ui.PostMessageW(Ui.ById(d, 1), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Ui.WaitGone(d, 8000);
            }
            Check(Ui.WaitListCount(main, 3, 5000), "3 passwords added");
            InitEntriesMenu();
            Check(MenuText(IDM_SELECT_ALL).Contains("All") && !MenuGrayed(IDM_SELECT_ALL), "Select All enabled on Passwords");
            Cmd(IDM_SELECT_ALL);
            Check(SelCount() == 3, "Select All selects 3 passwords");
            InitEntriesMenu();
            Check(MenuGrayed(IDM_EDIT_ENTRY), "Edit Password grayed on multi-select");
            Check(MenuText(IDM_DELETE_ENTRY) == "&Delete 3 Passwords", "Delete menu pluralizes: " + MenuText(IDM_DELETE_ENTRY));
            Cmd(IDM_EDIT_ENTRY);
            string em = DismissMb("MCSN Vault");
            Check(em != null && em.Contains("single"), "Edit multi-select shows single-entry info: " + em);

            // Ctrl+Down / Ctrl+Up
            ClearSel();
            SelRow(0, true);
            uint dummy;
            uint targetTid = Ui.GetWindowThreadProcessId(Lv(), out dummy);
            uint myTid = GetCurrentThreadId();
            if (AttachThreadInput(myTid, targetTid, true))
            {
                try
                {
                    byte[] saved = new byte[256];
                    GetKeyboardState(saved);
                    byte[] ks = (byte[])saved.Clone();
                    ks[VK_CONTROL] = 0x80;
                    SetKeyboardState(ks);
                    Ui.SendMessageW(Lv(), WM_KEYDOWN, (IntPtr)VK_DOWN, IntPtr.Zero);
                    Thread.Sleep(50);
                    Check(IsSel(0) && IsSel(1) && !IsSel(2), "Ctrl+Down adds row 1 keeping row 0");
                    Ui.SendMessageW(Lv(), WM_KEYDOWN, (IntPtr)VK_DOWN, IntPtr.Zero);
                    Thread.Sleep(50);
                    Check(SelCount() == 3, "Second Ctrl+Down selects all 3");
                    SetState(1, 0, LVIS_SELECTED);
                    Ui.SendMessageW(Lv(), WM_KEYDOWN, (IntPtr)VK_UP, IntPtr.Zero);
                    Thread.Sleep(50);
                    Check(IsSel(0) && IsSel(1) && IsSel(2), "Ctrl+Up selects row 1 keeping rows 0 & 2");
                    SetKeyboardState(saved);
                }
                finally { AttachThreadInput(myTid, targetTid, false); }
            }

            ClearSel(); SelRow(0, true); SelRow(2, false);
            Cmd(IDM_DELETE_ENTRY);
            string pd = DismissMb("Delete");
            Check(pd != null && pd.Contains("2 passwords"), "Passwords bulk delete prompt ok");
            Check(Ui.WaitListCount(main, 1, 5000) && Ui.ListSubItemText(main, 0, 0) == "PW2", "PW2 remains");

            // --- Notes ---
            Console.WriteLine("[Notes]");
            Ui.SelectTab(main, 2);
            foreach (string t in new[] { "N1", "N2", "N3" })
            {
                Cmd(IDM_ADD_ENTRY);
                IntPtr d = Ui.WaitTopLevel("Add Note", 5000);
                SendMessageW(Ui.ById(d, 1301), Ui.WM_SETTEXT, IntPtr.Zero, t);
                SendMessageW(Ui.ById(d, 1305), Ui.WM_SETTEXT, IntPtr.Zero, "b_" + t);
                Ui.PostMessageW(Ui.ById(d, 1), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Ui.WaitGone(d, 8000);
            }
            Check(Ui.WaitListCount(main, 3, 5000), "3 notes added");
            Cmd(IDM_SELECT_ALL);
            Check(SelCount() == 3, "Select All selects 3 notes");
            InitEntriesMenu();
            Check(MenuText(IDM_DELETE_ENTRY) == "&Delete 3 Notes" && MenuGrayed(IDM_EDIT_ENTRY), "Notes menu multi-select ok");
            ClearSel(); SelRow(0, true); SelRow(1, false);
            Cmd(IDM_DELETE_ENTRY);
            string nd = DismissMb("Delete");
            Check(nd != null && nd.Contains("2 notes"), "Notes bulk delete prompt ok");
            Check(Ui.WaitListCount(main, 1, 5000) && Ui.ListSubItemText(main, 0, 0) == "N3", "N3 remains");

            // --- Credit Cards ---
            Console.WriteLine("[Credit Cards]");
            Ui.SelectTab(main, 3);
            foreach (string t in new[] { "C1", "C2", "C3" })
            {
                Cmd(IDM_ADD_ENTRY);
                IntPtr d = Ui.WaitTopLevel("Add Credit Card", 5000);
                SendMessageW(Ui.ById(d, 1301), Ui.WM_SETTEXT, IntPtr.Zero, t);
                SendMessageW(Ui.ById(d, 1320), Ui.WM_SETTEXT, IntPtr.Zero, "4111111111111111");
                SendMessageW(Ui.ById(d, 1321), Ui.WM_SETTEXT, IntPtr.Zero, "H_" + t);
                SendMessageW(Ui.ById(d, 1322), Ui.WM_SETTEXT, IntPtr.Zero, "01/30");
                SendMessageW(Ui.ById(d, 1323), Ui.WM_SETTEXT, IntPtr.Zero, "123");
                Ui.PostMessageW(Ui.ById(d, 1), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Ui.WaitGone(d, 8000);
            }
            Check(Ui.WaitListCount(main, 3, 5000), "3 cards added");
            Cmd(IDM_SELECT_ALL);
            Check(SelCount() == 3, "Select All selects 3 cards");
            InitEntriesMenu();
            Check(MenuText(IDM_DELETE_ENTRY) == "&Delete 3 Credit Cards" && MenuGrayed(IDM_EDIT_ENTRY), "Cards menu multi-select ok");
            ClearSel(); SelRow(1, true); SelRow(2, false);
            Cmd(IDM_DELETE_ENTRY);
            string cd = DismissMb("Delete");
            Check(cd != null && cd.Contains("2 credit cards"), "Cards bulk delete prompt ok");
            Check(Ui.WaitListCount(main, 1, 5000) && Ui.ListSubItemText(main, 0, 0) == "C1", "C1 remains");

            // --- Files ---
            Console.WriteLine("[Files]");
            Ui.SelectTab(main, 0);
            int expected = 0;
            foreach (string f in new[] { f1, f2, f3 })
            {
                expected++;
                Cmd(IDM_UPLOAD_FILE);
                DriveFileDlg(f);
                Ui.WaitListCount(main, expected, 5000);
                Console.WriteLine("  [dbg] after upload " + Path.GetFileName(f) + ": count=" + Ui.ListCount(main));
            }
            Cmd(IDM_ADD_FOLDER);
            DriveFolderDlg(folderA);
            Thread.Sleep(300);
            // UploadFolderAction navigates into the newly uploaded folder; go back to root.
            if (Ui.ListCount(main) != 4)
            {
                Ui.PostMessageW(Ui.ById(main, IDC_BTN_UP), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                Thread.Sleep(300);
            }
            Check(Ui.WaitListCount(main, 4, 5000), "3 files + FolderA listed at root (count=" + Ui.ListCount(main) + ")");

            InitEntriesMenu();
            Check(MenuText(IDM_SELECT_ALL).Contains("All"), "Files menu has Select All");
            Cmd(IDM_SELECT_ALL);
            Check(SelCount() == 4, "Select All selects 4 items on Files tab");

            // Bulk export (alpha.txt + bravo.txt)
            ClearSel(); SelRow(RowOf("alpha.txt"), true); SelRow(RowOf("bravo.txt"), false);
            Cmd(IDM_EXPORT_FILE);
            DriveFolderDlg(exportDir);
            string exp = DismissMb("MCSN Vault");
            Check(exp != null && exp.Contains("2 files"), "Bulk export msg ok: " + exp);
            Check(File.Exists(Path.Combine(exportDir, "alpha.txt")) && File.ReadAllText(Path.Combine(exportDir, "alpha.txt")) == "content-alpha", "alpha.txt exported");
            Check(File.Exists(Path.Combine(exportDir, "bravo.txt")) && File.ReadAllText(Path.Combine(exportDir, "bravo.txt")) == "content-bravo", "bravo.txt exported");

            // Bulk export mixed (FolderA + charlie.txt)
            string mixExportDir = Path.Combine(tmp, "exported_mix");
            Directory.CreateDirectory(mixExportDir);
            ClearSel(); SelRow(RowOf("FolderA"), true); SelRow(RowOf("charlie.txt"), false);
            Cmd(IDM_EXPORT_FILE);
            DriveFolderDlg(mixExportDir);
            string mixExp = DismissMb("MCSN Vault");
            Check(mixExp != null && mixExp.Contains("1 folder") && mixExp.Contains("2 files"), "Mixed export msg ok: " + mixExp);
            Check(Directory.Exists(Path.Combine(mixExportDir, "FolderA", "SubEmpty")), "Mixed export keeps empty subfolder");
            Check(File.Exists(Path.Combine(mixExportDir, "FolderA", "inside.txt")), "Mixed export writes folder file");
            Check(File.Exists(Path.Combine(mixExportDir, "charlie.txt")), "Mixed export writes loose file");

            // Bulk copy + paste (2 files -> root)
            ClearSel(); SelRow(RowOf("alpha.txt"), true); SelRow(RowOf("bravo.txt"), false);
            Cmd(IDM_COPY_FILE);
            Cmd(IDM_PASTE_FILE);
            Check(Ui.WaitListCount(main, 6, 5000), "Bulk copy+paste creates 2 copies (count=" + Ui.ListCount(main) + ")");

            // Bulk cut + paste (1 alpha.txt + charlie.txt -> FolderA)
            ClearSel(); SelRow(RowOf("alpha.txt"), true); SelRow(RowOf("charlie.txt"), false);
            Cmd(IDM_CUT_FILE);
            DblClickRow(RowOf("FolderA"));
            Check(Ui.WaitListCount(main, 1, 5000), "Entered FolderA (count=" + Ui.ListCount(main) + ")");
            Cmd(IDM_PASTE_FILE);
            Check(Ui.WaitListCount(main, 3, 5000), "Bulk cut+paste moved 2 files into FolderA (count=" + Ui.ListCount(main) + ")");

            // Navigate up
            Ui.PostMessageW(Ui.ById(main, IDC_BTN_UP), Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
            Check(Ui.WaitListCount(main, 4, 5000), "Root has 4 items after cut+paste (count=" + Ui.ListCount(main) + ")");

            // Mixed bulk delete (FolderA + remaining alpha.txt)
            ClearSel(); SelRow(RowOf("FolderA"), true); SelRow(RowOf("alpha.txt"), false);
            Cmd(IDM_DELETE_FILE);
            string fd = DismissMb("Delete");
            Check(fd != null && fd.Contains("1 folder") && fd.Contains("1 file"), "Mixed delete prompt ok: " + fd);
            Check(Ui.WaitListCount(main, 2, 5000), "2 files remain after mixed delete (count=" + Ui.ListCount(main) + ")");
        }
        finally
        {
            if (!p.HasExited) p.Kill();
            p.WaitForExit(3000);
            try { Directory.Delete(tmp, true); } catch { }
        }

        Console.WriteLine("\n" + checks + " checks, " + failures + " failure(s)");
        Environment.Exit(failures == 0 ? 0 : 1);
    }
}
