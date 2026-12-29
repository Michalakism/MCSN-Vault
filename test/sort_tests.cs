// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

// Focused UI test for column-header sorting on the Files, Passwords, Notes
// and Credit Cards tabs. Compiled together with ui_tests.cs (which supplies
// the Ui automation helpers) using /main:SortTests.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

static class SortTests
{
    [DllImport("user32.dll")]
    static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")]
    static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("kernel32.dll")]
    static extern bool ReadProcessMemory(IntPtr proc, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    const uint LVM_GETHEADER = 0x101F;
    const uint HDM_GETITEMRECT = 0x1207;
    const uint WM_LBUTTONDOWN = 0x0201;
    const uint WM_LBUTTONUP = 0x0202;
    const int CB_SETCURSEL = 0x014E;
    const int IDC_ENTRY_CATEGORY = 1306;
    const int IDC_ENTRY_URL = 1304;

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
        Ui.WaitEnabled(main, 5000);
        Ui.PostMessageW(main, Ui.WM_COMMAND, (IntPtr)id, IntPtr.Zero);
        Thread.Sleep(400);
    }

    static void DriveFileDialog(string path, bool save)
    {
        IntPtr dlg = Ui.FileDialog(pid, 8000);
        if (dlg == IntPtr.Zero) { Console.WriteLine("  (file dialog never appeared)"); return; }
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
            else Thread.Sleep(250);
        }
        var btn = Ui.ById(dlg, 1);
        if (btn != IntPtr.Zero) Ui.PostMessageW(btn, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        else Ui.PostMessageW(dlg, Ui.WM_COMMAND, (IntPtr)1, IntPtr.Zero);
        Thread.Sleep(600);
        var confirm = Ui.TopLevelOf(pid, "#32770");
        if (confirm != IntPtr.Zero && confirm != dlg)
        {
            var yes = Ui.ById(confirm, 6);
            if (yes != IntPtr.Zero) Ui.PostMessageW(yes, Ui.BM_CLICK, IntPtr.Zero, IntPtr.Zero);
        }
    }

    static void ClickHeader(int col)
    {
        var lv = Ui.ByClass(main, "SysListView32");
        IntPtr header = SendMessageW(lv, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
        if (header == IntPtr.Zero) throw new Exception("header not found");
        var rect = new byte[16];
        Ui.RemoteBuffer remote = null;
        int x = 20, y = 8;
        try
        {
            remote = new Ui.RemoteBuffer(header, rect);
            SendMessageW(header, HDM_GETITEMRECT, (IntPtr)col, remote.Address);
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
        PostMessageW(header, WM_LBUTTONDOWN, (IntPtr)1, lp);
        PostMessageW(header, WM_LBUTTONUP, IntPtr.Zero, lp);
        Thread.Sleep(300);
    }

    static int HeaderFormat(int col)
    {
        var lv = Ui.ByClass(main, "SysListView32");
        IntPtr header = SendMessageW(lv, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
        var item = new byte[IntPtr.Size == 8 ? 88 : 56];
        BitConverter.GetBytes(0x0004).CopyTo(item, 0); // HDI_FORMAT
        Ui.RemoteBuffer remote = null;
        try
        {
            remote = new Ui.RemoteBuffer(header, item);
            SendMessageW(header, 0x120B, (IntPtr)col, remote.Address); // HDM_GETITEMW
            IntPtr read;
            ReadProcessMemory(remote.Process, remote.Address, item, (IntPtr)item.Length, out read);
            return BitConverter.ToInt32(item, IntPtr.Size == 8 ? 28 : 20);
        }
        finally { if (remote != null) remote.Dispose(); }
    }

    static string Column(int row, int col)
    {
        return Ui.ListSubItemText(main, row, col);
    }

    static string ColumnTexts(int col)
    {
        int n = Ui.ListCount(main);
        var parts = new List<string>();
        for (int i = 0; i < n; i++) parts.Add(Column(i, col));
        return string.Join("|", parts);
    }

    static void AddCategory(string name)
    {
        Command(Ui.IDM_MANAGE_CATEGORIES);
        var mf = Ui.WaitTopLevel("Manage Categories", 3000);
        if (mf == IntPtr.Zero) { Console.WriteLine("  (Manage Categories did not open)"); return; }
        Ui.ClickAsync(mf, Ui.IDC_FOLDER_ADD);
        var prompt = Ui.WaitTopLevel("Add Category", 3000);
        if (prompt != IntPtr.Zero)
        {
            Ui.SetText(prompt, Ui.IDC_PROMPT_TEXT, name);
            Ui.Click(prompt, Ui.IDOK);
            Ui.WaitGone(prompt, 3000);
        }
        Ui.Click(mf, Ui.IDCANCEL);
        Ui.WaitGone(mf, 3000);
        Thread.Sleep(300);
    }

    static void SelectCategory(IntPtr dlg, int index)
    {
        var combo = Ui.ById(dlg, IDC_ENTRY_CATEGORY);
        if (combo != IntPtr.Zero)
            SendMessageW(combo, CB_SETCURSEL, (IntPtr)index, IntPtr.Zero);
    }

    static void AddPassword(string title, string user, string url, int catIndex)
    {
        Command(Ui.IDM_ADD_ENTRY);
        var dlg = Ui.WaitTopLevel("Add Password", 3000);
        if (dlg == IntPtr.Zero) { Console.WriteLine("  (Add Password did not open)"); return; }
        Ui.SetText(dlg, Ui.IDC_ENTRY_TITLE, title);
        Ui.SetText(dlg, Ui.IDC_ENTRY_USERNAME, user);
        Ui.SetText(dlg, Ui.IDC_ENTRY_PASSWORD, "p@ssw0rd!");
        Ui.SetText(dlg, IDC_ENTRY_URL, url);
        SelectCategory(dlg, catIndex);
        Ui.Click(dlg, Ui.IDOK);
        Ui.WaitGone(dlg, 3000);
        Thread.Sleep(300);
    }

    static void AddNote(string title, string body, int catIndex)
    {
        Command(Ui.IDM_ADD_ENTRY);
        var dlg = Ui.WaitTopLevel("Add Note", 3000);
        if (dlg == IntPtr.Zero) { Console.WriteLine("  (Add Note did not open)"); return; }
        Ui.SetText(dlg, Ui.IDC_ENTRY_TITLE, title);
        Ui.SetText(dlg, Ui.IDC_ENTRY_NOTES, body);
        SelectCategory(dlg, catIndex);
        Ui.Click(dlg, Ui.IDOK);
        Ui.WaitGone(dlg, 3000);
        Thread.Sleep(300);
    }

    static void AddCard(string title, string holder, string exp, int catIndex)
    {
        Command(Ui.IDM_ADD_ENTRY);
        var dlg = Ui.WaitTopLevel("Add Credit Card", 3000);
        if (dlg == IntPtr.Zero) { Console.WriteLine("  (Add Credit Card did not open)"); return; }
        Ui.SetText(dlg, Ui.IDC_ENTRY_TITLE, title);
        Ui.SetText(dlg, Ui.IDC_CARD_NUMBER, "4111111111111111");
        Ui.SetText(dlg, Ui.IDC_CARD_HOLDER, holder);
        Ui.SetText(dlg, Ui.IDC_CARD_EXPIRATION, exp);
        Ui.SetText(dlg, Ui.IDC_CARD_CVV, "123");
        SelectCategory(dlg, catIndex);
        Ui.Click(dlg, Ui.IDOK);
        Ui.WaitGone(dlg, 3000);
        Thread.Sleep(300);
    }

    static void UploadFile(string path, string content)
    {
        System.IO.File.WriteAllText(path, content);
        var t = new Thread(() => DriveFileDialog(path, false));
        t.IsBackground = true;
        t.Start();
        Command(Ui.IDM_UPLOAD_FILE);
        t.Join(12000);
        Thread.Sleep(500);
    }

    static int Main(string[] args)
    {
        string exe = args.Length > 0 ? args[0] :
            System.IO.Path.GetFullPath(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\bin\Release\MCSN Vault.exe"));
        var proc = Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false });
        pid = (uint)proc.Id;
        var watchdog = new Thread(() => { Thread.Sleep(180000); try { proc.Kill(); } catch { } });
        watchdog.IsBackground = true;
        watchdog.Start();

        main = Ui.WaitTopLevel("MCSN Vault v.03", 10000);
        if (main == IntPtr.Zero) { Console.WriteLine("main window not found"); try { proc.Kill(); } catch { } return 2; }
        Thread.Sleep(300);

        string vaultPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mcsn_sort_test.mcsnv");
        if (System.IO.File.Exists(vaultPath)) System.IO.File.Delete(vaultPath);

        Command(Ui.IDM_NEW_VAULT);
        var cv = Ui.WaitTopLevel("Create Vault", 3000);
        if (cv == IntPtr.Zero) { Console.WriteLine("Create Vault did not open"); try { proc.Kill(); } catch { } return 2; }
        Ui.SetText(cv, Ui.IDC_VAULT_NAME, "Sort Test Vault");
        Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD, "master-password-123");
        Ui.SetText(cv, Ui.IDC_VAULT_PASSWORD_CONFIRM, "master-password-123");
        var driver = new Thread(() => DriveFileDialog(vaultPath, true));
        driver.IsBackground = true;
        driver.Start();
        Ui.Click(cv, Ui.IDOK);
        driver.Join(12000);
        Check(Ui.WaitGone(cv, 8000), "vault created");

        // ---- Passwords tab ---------------------------------------------
        Console.WriteLine("[Passwords tab sorting]");
        Ui.SelectTab(main, 1);
        AddCategory("CatB");
        AddCategory("CatA");
        AddCategory("CatC");
        // Categories are appended in order: CatB=1, CatA=2, CatC=3.
        AddPassword("Charlie", "u3", "c.com", 1); // CatB
        AddPassword("Alpha", "u1", "a.com", 2);   // CatA
        AddPassword("Bravo", "u2", "b.com", 3);   // CatC
        Check(Ui.WaitListCount(main, 3, 5000), "three passwords listed (count=" + Ui.ListCount(main) + ")");
        Check(ColumnTexts(0) == "Charlie|Alpha|Bravo", "initial order is insertion order (got '" + ColumnTexts(0) + "')");

        ClickHeader(0);
        Check(ColumnTexts(0) == "Alpha|Bravo|Charlie", "Title first click sorts ascending (got '" + ColumnTexts(0) + "')");
        Check((HeaderFormat(0) & 0x400) != 0 && (HeaderFormat(0) & 0x200) == 0, "ascending arrow shown on Title header (fmt=0x" + HeaderFormat(0).ToString("X") + ")");
        ClickHeader(0);
        Check(ColumnTexts(0) == "Charlie|Bravo|Alpha", "Title second click sorts descending (got '" + ColumnTexts(0) + "')");
        Check((HeaderFormat(0) & 0x200) != 0 && (HeaderFormat(0) & 0x400) == 0, "descending arrow shown on Title header (fmt=0x" + HeaderFormat(0).ToString("X") + ")");

        ClickHeader(1);
        Check(ColumnTexts(1) == "u1|u2|u3", "Username first click sorts ascending (got '" + ColumnTexts(1) + "')");
        ClickHeader(1);
        Check(ColumnTexts(1) == "u3|u2|u1", "Username second click sorts descending (got '" + ColumnTexts(1) + "')");

        ClickHeader(2);
        Check(ColumnTexts(2) == "a.com|b.com|c.com", "URL first click sorts ascending (got '" + ColumnTexts(2) + "')");
        ClickHeader(2);
        Check(ColumnTexts(2) == "c.com|b.com|a.com", "URL second click sorts descending (got '" + ColumnTexts(2) + "')");

        ClickHeader(3);
        Check(ColumnTexts(3) == "CatA|CatB|CatC", "Category first click sorts ascending (got '" + ColumnTexts(3) + "')");
        ClickHeader(3);
        Check(ColumnTexts(3) == "CatC|CatB|CatA", "Category second click sorts descending (got '" + ColumnTexts(3) + "')");

        // ---- Notes tab -------------------------------------------------
        Console.WriteLine("[Notes tab sorting]");
        Ui.SelectTab(main, 2);
        AddCategory("NCatB");
        AddCategory("NCatA");
        AddCategory("NCatC");
        AddNote("Zeta", "mmm", 1);  // NCatB
        AddNote("Alpha", "zzz", 2); // NCatA
        AddNote("Mid", "aaa", 3);   // NCatC
        Check(Ui.WaitListCount(main, 3, 5000), "three notes listed (count=" + Ui.ListCount(main) + ")");

        ClickHeader(0);
        Check(ColumnTexts(0) == "Alpha|Mid|Zeta", "Note Title ascending (got '" + ColumnTexts(0) + "')");
        ClickHeader(0);
        Check(ColumnTexts(0) == "Zeta|Mid|Alpha", "Note Title descending (got '" + ColumnTexts(0) + "')");

        ClickHeader(1);
        Check(ColumnTexts(1) == "NCatA|NCatB|NCatC", "Note Category ascending (got '" + ColumnTexts(1) + "')");
        ClickHeader(1);
        Check(ColumnTexts(1) == "NCatC|NCatB|NCatA", "Note Category descending (got '" + ColumnTexts(1) + "')");

        ClickHeader(2);
        Check(ColumnTexts(2) == "aaa|mmm|zzz", "Note body ascending (got '" + ColumnTexts(2) + "')");
        ClickHeader(2);
        Check(ColumnTexts(2) == "zzz|mmm|aaa", "Note body descending (got '" + ColumnTexts(2) + "')");

        // ---- Credit Cards tab ------------------------------------------
        Console.WriteLine("[Credit Cards tab sorting]");
        Ui.SelectTab(main, 3);
        AddCategory("CCatB");
        AddCategory("CCatA");
        AddCategory("CCatC");
        AddCard("Card C", "Zoe", "12/29", 1); // CCatB
        AddCard("Card A", "Amy", "01/28", 2); // CCatA
        AddCard("Card B", "Mia", "06/30", 3); // CCatC
        Check(Ui.WaitListCount(main, 3, 5000), "three cards listed (count=" + Ui.ListCount(main) + ")");

        ClickHeader(0);
        Check(ColumnTexts(0) == "Card A|Card B|Card C", "Card Title ascending (got '" + ColumnTexts(0) + "')");
        ClickHeader(0);
        Check(ColumnTexts(0) == "Card C|Card B|Card A", "Card Title descending (got '" + ColumnTexts(0) + "')");

        ClickHeader(1);
        Check(ColumnTexts(1) == "A\u2022\u2022|M\u2022\u2022|Z\u2022\u2022", "Cardholder ascending (got '" + ColumnTexts(1) + "')");
        ClickHeader(1);
        Check(ColumnTexts(1) == "Z\u2022\u2022|M\u2022\u2022|A\u2022\u2022", "Cardholder descending (got '" + ColumnTexts(1) + "')");

        ClickHeader(2);
        Check(ColumnTexts(2) == "\u2022\u2022/\u2022\u2022|\u2022\u2022/\u2022\u2022|\u2022\u2022/\u2022\u2022", "Expiration column is masked");
        // Expiration is masked in the list, so verify the underlying order via Title.
        Check(ColumnTexts(0) == "Card A|Card C|Card B", "Expiration ascending by date (got '" + ColumnTexts(0) + "')");
        ClickHeader(2);
        Check(ColumnTexts(0) == "Card B|Card C|Card A", "Expiration descending by date (got '" + ColumnTexts(0) + "')");

        ClickHeader(3);
        Check(ColumnTexts(3) == "CCatA|CCatB|CCatC", "Card Category ascending (got '" + ColumnTexts(3) + "')");
        ClickHeader(3);
        Check(ColumnTexts(3) == "CCatC|CCatB|CCatA", "Card Category descending (got '" + ColumnTexts(3) + "')");

        // ---- Files tab -------------------------------------------------
        Console.WriteLine("[Files tab sorting]");
        Ui.SelectTab(main, 0);
        string dir = System.IO.Path.GetTempPath();
        UploadFile(System.IO.Path.Combine(dir, "mcsn_sort_c.txt"), new string('c', 3000));
        UploadFile(System.IO.Path.Combine(dir, "mcsn_sort_a.txt"), "a");
        UploadFile(System.IO.Path.Combine(dir, "mcsn_sort_b.txt"), new string('b', 300));
        Check(Ui.WaitListCount(main, 3, 8000), "three files listed (count=" + Ui.ListCount(main) + ")");

        ClickHeader(0);
        Check(ColumnTexts(0) == "mcsn_sort_a.txt|mcsn_sort_b.txt|mcsn_sort_c.txt", "File Name ascending (got '" + ColumnTexts(0) + "')");
        ClickHeader(0);
        Check(ColumnTexts(0) == "mcsn_sort_c.txt|mcsn_sort_b.txt|mcsn_sort_a.txt", "File Name descending (got '" + ColumnTexts(0) + "')");

        ClickHeader(1);
        Check(ColumnTexts(0) == "mcsn_sort_a.txt|mcsn_sort_b.txt|mcsn_sort_c.txt", "Size ascending (got '" + ColumnTexts(0) + "')");
        ClickHeader(1);
        Check(ColumnTexts(0) == "mcsn_sort_c.txt|mcsn_sort_b.txt|mcsn_sort_a.txt", "Size descending (got '" + ColumnTexts(0) + "')");

        ClickHeader(2);
        Check(Ui.ListCount(main) == 3, "Folder column click keeps all rows (count=" + Ui.ListCount(main) + ")");

        Console.WriteLine();
        Console.WriteLine(checks + " checks, " + failures + " failure(s)");
        try { proc.Kill(); } catch { }
        return failures == 0 ? 0 : 1;
    }
}
