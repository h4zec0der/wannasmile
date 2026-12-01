#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "bigint.h"
#include "recover.h"

namespace fs = std::filesystem;

static const wchar_t* kVersion = L"wannasmile 1.0.1";

static void out(const std::wstring& text)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    if (h && h != INVALID_HANDLE_VALUE && WriteConsoleW(h, text.c_str(), (DWORD)text.size(), &written, nullptr))
        return;
    int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string utf8(need > 0 ? need : 0, '\0');
    if (need > 0)
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), utf8.data(), need, nullptr, nullptr);
    std::fwrite(utf8.data(), 1, utf8.size(), stdout);
}

static void line(const std::wstring& text = L"")
{
    out(text + L"\n");
}

static std::vector<std::wstring> kProcessNames = {
    L"@wanadecryptor@.exe", L"tasksche.exe",
    L"taskdl.exe", L"taskse.exe", L"wcry.exe", L"mssecsvc.exe"
};

static std::vector<std::wstring> kFileNames = {
    L"@wanadecryptor@.exe", L"@wanadecryptor@.exe.lnk",
    L"@wanadecryptor@.bmp", L"@please_read_me@.txt",
    L"tasksche.exe", L"taskdl.exe", L"taskse.exe", L"taskhsvc.exe",
    L"tor.exe", L"wcry.exe", L"mssecsvc.exe", L"00000000.res", L"qeriuwjhrf"
};

static std::vector<std::wstring> kRunMarkers = {
    L"tasksche", L"taskse", L"taskdl", L"mssecsvc", L"wanacry", L"wcry",
    L"@wana", L"taskhsvc"
};

static std::wstring lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

static bool sameName(const std::wstring& a, const std::wstring& b)
{
    return lower(a) == lower(b);
}

static bool askYes(const std::wstring& question)
{
    out(question + L" [y/N] ");
    std::string answer;
    if (!std::getline(std::cin, answer))
        return false;
    return !answer.empty() && (answer[0] == 'y' || answer[0] == 'Y');
}

static int killProcesses(bool apply)
{
    DWORD ids[1024];
    DWORD needed = 0;
    if (!EnumProcesses(ids, sizeof(ids), &needed))
        return 0;
    DWORD count = needed / sizeof(DWORD);
    int killed = 0;

    for (DWORD i = 0; i < count; i++) {
        if (!ids[i] || ids[i] == GetCurrentProcessId())
            continue;
        HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_TERMINATE,
                                  FALSE, ids[i]);
        if (!proc)
            continue;
        wchar_t path[MAX_PATH] = { 0 };
        if (GetModuleFileNameExW(proc, nullptr, path, MAX_PATH)) {
            std::wstring full = path;
            std::wstring name = fs::path(full).filename().wstring();
            bool match = false;
            for (const std::wstring& bad : kProcessNames) {
                if (sameName(name, bad))
                    match = true;
            }
            if (sameName(name, L"tor.exe") || sameName(name, L"taskhsvc.exe"))
                match = lower(full).find(L"taskdata") != std::wstring::npos;
            if (match) {
                out(L"  process   " + full + L" (pid " + std::to_wstring(ids[i]) + L")\n");
                if (apply && TerminateProcess(proc, 1))
                    killed++;
            }
        }
        CloseHandle(proc);
    }
    return killed;
}

static int cleanServices(bool apply)
{
    static const wchar_t* names[] = { L"mssecsvc2.0", L"Microsoft Security Center (2.0) Service" };
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm)
        return 0;
    int removed = 0;
    for (const wchar_t* name : names) {
        SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
        if (!svc)
            continue;
        out(std::wstring(L"  service   ") + name + L"\n");
        if (apply) {
            SERVICE_STATUS status;
            ControlService(svc, SERVICE_CONTROL_STOP, &status);
            if (DeleteService(svc))
                removed++;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return removed;
}

static void deleteKeyTree(HKEY root, const std::wstring& sub, bool apply, int& removed)
{
    HKEY key;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS)
        return;

    std::vector<std::wstring> children;
    wchar_t name[512];
    DWORD index = 0;
    for (;;) {
        DWORD size = 512;
        if (RegEnumKeyExW(key, index, name, &size, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        children.push_back(name);
        index++;
    }
    RegCloseKey(key);

    for (const std::wstring& child : children)
        deleteKeyTree(root, sub + L"\\" + child, apply, removed);

    if (apply) {
        if (RegDeleteKeyW(root, sub.c_str()) == ERROR_SUCCESS)
            removed++;
    } else {
        removed++;
    }
}

static int cleanRegistry(bool apply)
{
    int found = 0;
    const wchar_t* keys[] = {
        L"Software\\WanaCrypt0r",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
    };
    HKEY roots[] = { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE };

    for (int r = 0; r < 2; r++) {
        for (const wchar_t* sub : keys) {
            bool isRunKey = std::wstring(sub).find(L"Run") != std::wstring::npos;
            if (!isRunKey) {
                HKEY test;
                if (RegOpenKeyExW(roots[r], sub, 0, KEY_READ, &test) != ERROR_SUCCESS)
                    continue;
                RegCloseKey(test);
                out(std::wstring(L"  registry  ") + sub + L"\n");
                deleteKeyTree(roots[r], sub, apply, found);
                continue;
            }

            HKEY key;
            if (RegOpenKeyExW(roots[r], sub, 0, KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS)
                continue;

            std::vector<std::wstring> victims;
            DWORD index = 0;
            for (;;) {
                wchar_t name[512];
                DWORD nameSize = 512;
                BYTE data[2048];
                DWORD dataSize = sizeof(data);
                DWORD type = 0;
                LONG rc = RegEnumValueW(key, index, name, &nameSize, nullptr, &type, data, &dataSize);
                if (rc == ERROR_NO_MORE_ITEMS)
                    break;
                if (rc != ERROR_SUCCESS) {
                    index++;
                    continue;
                }
                std::wstring text;
                if (type == REG_SZ || type == REG_EXPAND_SZ)
                    text = (const wchar_t*)data;
                std::wstring low = lower(text);
                for (const std::wstring& marker : kRunMarkers) {
                    if (low.find(marker) != std::wstring::npos) {
                        out(L"  registry  " + std::wstring(sub) + L"\\" + name + L"\n");
                        victims.push_back(name);
                        found++;
                        break;
                    }
                }
                index++;
            }
            for (const std::wstring& victim : victims) {
                if (apply)
                    RegDeleteValueW(key, victim.c_str());
            }
            RegCloseKey(key);
        }
    }

    if (apply) {
        HKEY desktop;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, KEY_READ | KEY_WRITE, &desktop) == ERROR_SUCCESS) {
            RegDeleteValueW(desktop, L"Wallpaper");
            RegDeleteValueW(desktop, L"TileWallpaper");
            RegDeleteValueW(desktop, L"WallpaperStyle");
            RegCloseKey(desktop);
        }
    }
    return found;
}

static int cleanFiles(const fs::path& root, bool apply)
{
    std::error_code ec;
    if (!fs::is_directory(root, ec))
        return 0;

    std::vector<fs::path> files;
    std::vector<fs::path> dirs;

    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec)
            break;
        std::error_code fec;
        fs::path path = it->path();
        if (it->is_directory(fec)) {
            if (sameName(path.filename().wstring(), L"TaskData"))
                dirs.push_back(path);
            continue;
        }
        if (!it->is_regular_file(fec))
            continue;

        std::wstring name = lower(path.filename().wstring());
        bool hit = false;
        for (const std::wstring& bad : kFileNames)
            if (name == bad)
                hit = true;
        if (!hit && name.size() > 5 && name.compare(name.size() - 5, 5, L".wnry") == 0)
            hit = true;

        if (hit) {
            out(L"  file      " + path.wstring() + L"\n");
            files.push_back(path);
        }
    }

    for (const fs::path& d : dirs)
        out(L"  folder    " + d.wstring() + L"\n");

    if (!apply)
        return (int)(files.size() + dirs.size());

    int removed = 0;
    for (const fs::path& f : files) {
        SetFileAttributesW(f.c_str(), FILE_ATTRIBUTE_NORMAL);
        std::error_code rec;
        if (fs::remove(f, rec))
            removed++;
    }
    for (const fs::path& d : dirs) {
        std::error_code rec;
        removed += (int)fs::remove_all(d, rec);
    }

    wchar_t windir[MAX_PATH] = { 0 };
    GetWindowsDirectoryW(windir, MAX_PATH);
    const wchar_t* leftovers[] = { L"mssecsvc.exe", L"tasksche.exe", L"qeriuwjhrf" };
    for (const wchar_t* name : leftovers) {
        fs::path p = fs::path(windir) / name;
        std::error_code rec;
        if (fs::exists(p, rec)) {
            out(L"  file      " + p.wstring() + L"\n");
            SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (fs::remove(p, rec))
                removed++;
        }
    }
    return removed;
}

static void restoreWallpaper()
{
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, nullptr, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
}

static void runCleanup(const fs::path& root, bool apply)
{
    line(apply ? L"\nRemoving malware artifacts:" : L"\nMalware artifacts that would be removed:");
    int processes = killProcesses(apply);
    int services = cleanServices(apply);
    int registry = cleanRegistry(apply);
    int files = cleanFiles(root, apply);
    if (apply)
        restoreWallpaper();

    line(L"");
    line(std::wstring(apply ? L"Removed: " : L"Found: ") +
         std::to_wstring(processes) + L" process(es), " +
         std::to_wstring(services) + L" service(s), " +
         std::to_wstring(registry) + L" registry entry(ies), " +
         std::to_wstring(files) + L" file(s)");
    if (apply)
        line(L"Desktop wallpaper reset. Reboot is recommended after cleanup.");
}

static void scanShallow(const fs::path& dir, ScanResult& into)
{
    std::error_code ec;
    fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec);
    fs::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec)
            break;
        std::error_code fec;
        if (!it->is_regular_file(fec))
            continue;
        fs::path path = it->path();
        std::wstring name = lower(path.filename().wstring());
        if (name.size() <= 4)
            continue;
        std::wstring tail = name.substr(name.size() - 4);
        if (tail == L".pky")
            into.pky.push_back(path);
        else if (tail == L".dky")
            into.dky.push_back(path);
        else if (tail == L".eky")
            into.eky.push_back(path);
    }
}

static DWORD g_fermatStart = 0;

static void reportFermatProgress(uint64_t done, uint64_t total)
{
    DWORD elapsed = GetTickCount() - g_fermatStart;
    wchar_t line[160];
    swprintf(line, 160, L"    checked %llu of %llu iterations, %lu s",
             (unsigned long long)done, (unsigned long long)total,
             (unsigned long)elapsed / 1000);
    out(std::wstring(line) + L"\n");
}

static bool recoverKey(const ScanResult& scan, const std::string& memdumpPath, uint64_t maxIter, RsaKey& key)
{
    for (const fs::path& dky : scan.dky) {
        std::ifstream in;
        openRead(in, dky);
        std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                       std::istreambuf_iterator<char>());
        RsaKey candidate;
        if (parsePrivateBlob(blob, candidate) && candidate.valid()) {
            if (!scan.encrypted.empty() && !keyFitsAny(scan.encrypted, candidate)) {
                line(L"[!] " + dky.wstring() + L" does not belong to these files, skipping");
                continue;
            }
            key = candidate;
            key.source = "00000000.dky";
            line(L"[+] private key loaded from " + dky.wstring());
            return true;
        }
    }

    if (!memdumpPath.empty()) {
        line(L"[*] scanning memory image for a private key blob");
        Big want;
        bool haveWant = false;
        if (!scan.pky.empty()) {
            std::ifstream in;
            openRead(in, scan.pky.front());
            std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                           std::istreambuf_iterator<char>());
            Big e;
            haveWant = parsePublicBlob(blob, want, e);
        }
        std::string where;
        if (carvePrivateKey(memdumpPath, haveWant ? &want : nullptr, key, where)) {
            key.source = where;
            line(L"[+] private key carved from memory image");
            return true;
        }
        line(L"[-] no usable key in the memory image");
    }

    for (const fs::path& pky : scan.pky) {
        std::ifstream in;
        openRead(in, pky);
        std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                       std::istreambuf_iterator<char>());
        Big n, e;
        if (!parsePublicBlob(blob, n, e))
            continue;

        line(L"[*] public key: " + std::to_wstring(n.bitLength()) + L" bits  (" + pky.wstring() + L")");
        line(L"[*] trying Fermat factorisation, this takes a moment");

        DWORD started = GetTickCount();
        g_fermatStart = started;
        Big p, q;
        if (fermatFactor(n, maxIter, p, q, reportFermatProgress)) {
            RsaKey candidate;
            if (makeKeyFromPrimes(p, q, e, candidate)) {
                if (!scan.encrypted.empty() && !keyFitsAny(scan.encrypted, candidate)) {
                    line(L"[!] " + pky.wstring() + L" does not belong to these files, skipping");
                    continue;
                }
                key = candidate;
                key.source = "fermat factorisation of 00000000.pky";
                DWORD spent = GetTickCount() - started;
                line(L"[+] key recovered in " + std::to_wstring(spent) + L" ms");
                return true;
            }
        }
        line(L"[-] factoring failed within the iteration budget.");
        line(L"    The key pair was not produced by the vulnerable CryptoAPI, so the");
        line(L"    public key alone is not enough. Options:");
        line(L"    1) run again with --max-iter 20000000 for a longer search");
        line(L"    2) take a memory image before rebooting and use --memdump");
    }
    return false;
}

static void printBanner()
{
    line(L"");
    line(std::wstring(L"  ") + kVersion);
    line(L"  WannaCry (WanaCrypt0r 2.0) data recovery and cleanup");
    line(L"  for your own machine and your own files only");
    line(L"");
}

static void usage()
{
    line(L"usage: wannasmile.exe <folder-or-file> [options]");
    line(L"");
    line(L"  options:");
    line(L"    --out <dir>        where to write recovered files (default: <folder>\\restored)");
    line(L"    --memdump <file>   raw memory image to carve the private key from");
    line(L"    --clean            remove malware after recovery without asking");
    line(L"    --dry-run          only list what cleanup would delete");
    line(L"    --force            keep output even if the file type is not recognised");
    line(L"    --max-iter <n>     Fermat iteration limit (default 4000000)");
    line(L"    --help");
    line(L"");
    line(L"  tip: you can drag a folder or a .WNCRY file onto the exe");
    line(L"");
}

int wmain(int argc, wchar_t** argv)
{
    SetConsoleTitleW(L"wannasmile");
    printBanner();

    fs::path root;
    fs::path outDir;
    std::string memdump;
    bool clean = false;
    bool dryRun = false;
    bool force = false;
    uint64_t maxIter = 4000000;

    for (int i = 1; i < argc; i++) {
        std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h") {
            usage();
            return 0;
        } else if (arg == L"--clean") {
            clean = true;
        } else if (arg == L"--dry-run") {
            dryRun = true;
        } else if (arg == L"--force") {
            force = true;
        } else if (arg == L"--out" && i + 1 < argc) {
            outDir = argv[++i];
        } else if (arg == L"--memdump" && i + 1 < argc) {
            std::wstring p = argv[++i];
            memdump.assign(p.begin(), p.end());
        } else if (arg == L"--max-iter" && i + 1 < argc) {
            maxIter = _wcstoui64(argv[++i], nullptr, 10);
        } else if (root.empty()) {
            root = arg;
        }
    }

    if (root.empty()) {
        wchar_t module[MAX_PATH] = { 0 };
        GetModuleFileNameW(nullptr, module, MAX_PATH);
        fs::path exeDir = fs::path(module).parent_path();
        line(L"  Drop a folder or a .WNCRY file onto this program, or type a path.");
        out(L"  Path [" + exeDir.wstring() + L"]: ");
        std::wstring typed;
        std::getline(std::wcin, typed);
        root = typed.empty() ? exeDir : fs::path(typed);
        if (!root.empty() && root.wstring().size() >= 2 && root.wstring().front() == L'"' &&
            root.wstring().back() == L'"')
            root = root.wstring().substr(1, root.wstring().size() - 2);
    }

    std::error_code ec;
    if (!fs::exists(root, ec)) {
        line(L"[!] path not found: " + root.wstring());
        return 2;
    }
    if (fs::is_regular_file(root, ec))
        root = root.parent_path();
    root = fs::absolute(root, ec);

    line(L"  target: " + root.wstring());
    line(L"");

    if (outDir.empty())
        outDir = root / L"restored";

    ScanResult scan = scanTree(root);

    if (scan.pky.empty() && scan.dky.empty()) {
        fs::path up = root;
        for (int level = 0; level < 3 && up.has_parent_path(); level++) {
            fs::path parent = up.parent_path();
            if (parent == up)
                break;
            ScanResult above;
            scanShallow(parent, above);
            if (!above.pky.empty() || !above.dky.empty()) {
                scan.pky = above.pky;
                scan.dky = above.dky;
                scan.eky = above.eky;
                line(L"[*] key material found in " + parent.wstring());
                break;
            }
            up = parent;
        }
    }

    line(L"[*] scanned: " + std::to_wstring(scan.encrypted.size()) + L" encrypted file(s), " +
         std::to_wstring(scan.encBytes / 1024) + L" KiB");
    line(L"[*] keys found: " + std::to_wstring(scan.pky.size()) + L" pky, " +
         std::to_wstring(scan.dky.size()) + L" dky, " +
         std::to_wstring(scan.eky.size()) + L" eky");

    if (scan.encrypted.empty()) {
        line(L"[!] no WANACRY containers found in this folder");
        if (clean) {
            runCleanup(root, !dryRun);
        } else if (askYes(L"Search the whole folder for leftover malware artifacts?")) {
            runCleanup(root, !dryRun);
        }
        return 1;
    }

    RsaKey key;
    bool haveKey = recoverKey(scan, memdump, maxIter, key);
    if (!haveKey) {
        line(L"");
        line(L"[!] no key could be recovered from this machine.");
        line(L"    The private key exists only in the RAM of the infected computer:");
        line(L"    - take a memory image before rebooting and rerun with --memdump image.raw");
        line(L"    - look for 00000000.dky in shadow copies, pagefile.sys, hiberfil.sys");
        line(L"    - keys created by Windows 8 and newer cannot be recovered at all");
        if (askYes(L"Remove the malware anyway?")) {
            runCleanup(root, !dryRun);
        }
        return 1;
    }

    line(L"[+] key source: " + std::wstring(key.source.begin(), key.source.end()));
    line(L"");
    line(L"Decrypting:");

    int okCount = 0;
    uint64_t restoredBytes = 0;
    for (const fs::path& file : scan.encrypted) {
        fs::path rel = fs::relative(file, root, ec);
        if (ec)
            rel = file.filename();
        fs::path relDir = rel.parent_path();

        DecryptOutcome result = decryptFile(file, key, outDir, relDir, force);
        std::wstring name = file.filename().wstring();
        if (result.ok) {
            okCount++;
            restoredBytes += result.bytes;
            std::wstring note;
            if (result.partial)
                note = L"  (partial, the container was truncated)";
            line(L"  OK    " + name + L"  ->  " + std::wstring(result.kind.begin(), result.kind.end()) +
                 L" [" + std::wstring(result.mode.begin(), result.mode.end()) + L"]" + note);
        } else {
            line(L"  FAIL  " + name + L"  (" + std::wstring(result.reason.begin(), result.reason.end()) + L")");
        }
    }

    line(L"");
    line(L"[*] recovered " + std::to_wstring(okCount) + L" of " +
         std::to_wstring(scan.encrypted.size()) + L" file(s), " +
         std::to_wstring(restoredBytes / 1024) + L" KiB written to " + outDir.wstring());

    if (clean) {
        runCleanup(root, !dryRun);
    } else if (askYes(L"\nRemove the ransomware from this machine now?")) {
        runCleanup(root, !dryRun);
    } else {
        line(L"\nCleanup skipped. Run again with --clean to remove the malware.");
    }

    line(L"");
    return okCount > 0 ? 0 : 1;
}
