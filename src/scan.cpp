#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "bigint.h"
#include "recover.h"
#include "scan.h"

namespace fs = std::filesystem;

struct ScanOptions {
    fs::path outDir = L"scan";
    fs::path keyFolder;
    unsigned spanSeconds = 0;
    unsigned olderSeconds = 2;
    unsigned frameMs = 40;
    uint64_t capMb = 1024;
    std::wstring onlyName;
    bool silent = false;
};

struct ScanStats {
    std::atomic<uint64_t> processes{ 0 };
    std::atomic<uint64_t> passes{ 0 };
    std::atomic<uint64_t> pages{ 0 };
    std::atomic<uint64_t> bytes{ 0 };
    std::atomic<uint64_t> hits{ 0 };
};

static ScanOptions g_opt;
static ScanStats g_stats;
static std::mutex g_print;
static std::mutex g_hot;
static std::deque<fs::path> g_hotFiles;
static std::atomic<bool> g_stop{ false };
static std::atomic<bool> g_found{ false };
static Big g_modulus;
static Big g_exp(65537);
static bool g_haveModulus = false;
static std::vector<unsigned char> g_modBe;
static std::vector<unsigned char> g_modLe;
static std::vector<fs::path> g_probe;
static uint64_t g_deadline = 0;
static std::atomic<uint64_t> g_savedKey{ 0 };

static void say(const std::wstring& text)
{
    std::lock_guard<std::mutex> lock(g_print);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR) {
        DWORD written = 0;
        WriteConsoleW(h, text.c_str(), (DWORD)text.size(), &written, nullptr);
        const wchar_t nl[2] = { L'\r', L'\n' };
        WriteConsoleW(h, nl, 2, &written, nullptr);
    } else {
        int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
        std::string utf8(need > 0 ? need : 0, '\0');
        if (need > 0)
            WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), utf8.data(), need, nullptr, nullptr);
        std::fwrite(utf8.data(), 1, utf8.size(), stdout);
        std::fwrite("\n", 1, 1, stdout);
        std::fflush(stdout);
    }
}

static std::wstring lowerFile(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    std::wstring file = pos == std::wstring::npos ? path : path.substr(pos + 1);
    for (wchar_t& c : file)
        if (c >= L'A' && c <= L'Z')
            c = (wchar_t)(c - L'A' + L'a');
    return file;
}

static bool raisePrivilege()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid;
    std::memset(&luid, 0, sizeof(luid));
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE;
    }
    CloseHandle(token);
    return ok;
}

static uint64_t fileTicks(const FILETIME& ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

static uint32_t pageHash(const unsigned char* data, size_t size)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < size; i++) {
        hash ^= data[i];
        hash *= 16777619u;
    }
    return hash;
}

static bool hasNeedle(const unsigned char* data, size_t size)
{
    if (!g_haveModulus || g_modBe.empty())
        return false;
    size_t nb = g_modBe.size();
    if (size < nb)
        return false;
    for (size_t i = 0; i + nb <= size; i++) {
        if (data[i] == g_modBe[0] && std::memcmp(data + i, g_modBe.data(), nb) == 0)
            return true;
        if (data[i] == g_modLe[0] && std::memcmp(data + i, g_modLe.data(), nb) == 0)
            return true;
    }
    return false;
}

static bool hasBlobMarker(const unsigned char* data, size_t size)
{
    for (size_t i = 0; i + 8 <= size; i++) {
        if (data[i] == 'R' && data[i + 1] == 'S' && data[i + 2] == 'A' &&
            (data[i + 3] == '2' || data[i + 3] == '1'))
            return true;
        if (data[i] == 0x07 && data[i + 1] == 0x02 && data[i + 2] == 0x00 && data[i + 3] == 0x00)
            return true;
    }
    return false;
}

static void queueHot(const fs::path& file)
{
    std::lock_guard<std::mutex> lock(g_hot);
    g_hotFiles.push_back(file);
}

static std::mutex g_hotSeen;
static std::set<uint32_t> g_hotHashes;

static void hotFrom(DWORD pid, const unsigned char* data, size_t size, const wchar_t* why)
{
    static std::atomic<uint64_t> counter{ 0 };
    uint32_t mark = pageHash(data, size < 4096 ? size : 4096);
    {
        std::lock_guard<std::mutex> lock(g_hotSeen);
        if (!g_hotHashes.insert(mark).second)
            return;
    }
    uint64_t n = counter++;
    fs::path file = g_opt.outDir / (L"hot_" + std::to_wstring(pid) + L"_" + std::to_wstring(n) + L".bin");
    std::ofstream out;
    openWrite(out, file);
    if (!out)
        return;
    out.write((const char*)data, (std::streamsize)size);
    out.close();

    g_stats.hits++;
    say(L"[*] " + std::wstring(why) + L" in pid " + std::to_wstring(pid) + L", kept " +
        std::to_wstring(size / 1024) + L" KiB in " + file.wstring());
    queueHot(file);
}

static void tryKey(const fs::path& file)
{
    if (!g_haveModulus || g_found)
        return;

    RsaKey key;
    std::string where;
    if (carvePrivateKey(file, g_haveModulus ? &g_modulus : nullptr, key, where, nullptr,
                        g_probe.empty() ? nullptr : &g_probe)) {
        std::vector<unsigned char> blob;
        if (serializePrivateBlob(key, blob) && !blob.empty()) {
            fs::path out = g_opt.outDir / L"key.bin";
            std::ofstream f;
            openWrite(f, out);
            f.write((const char*)blob.data(), (std::streamsize)blob.size());
            f.close();
            g_found = true;
            say(L"");
            say(L"  ####  private key captured  ####");
            say(L"[+] " + out.wstring() + L", " + std::to_wstring(blob.size()) + L" bytes");
            say(L"    next: wannasmile.exe \"<folder>\" \"<that file>\" --make-dky");
            say(L"");
        }
        return;
    }

    HuntInfo info;
    std::string found;
    if (huntPrimes(file, g_modulus, g_exp, g_probe.empty() ? nullptr : &g_probe, key, found, &info,
                   true, nullptr)) {
        std::vector<unsigned char> blob;
        if (serializePrivateBlob(key, blob) && !blob.empty()) {
            fs::path out = g_opt.outDir / L"key.bin";
            std::ofstream f;
            openWrite(f, out);
            f.write((const char*)blob.data(), (std::streamsize)blob.size());
            f.close();
            g_found = true;
            say(L"");
            say(L"  ####  primes captured, key rebuilt  ####");
            say(L"[+] " + out.wstring() + L", " + std::to_wstring(blob.size()) + L" bytes");
            say(L"    next: wannasmile.exe \"<folder>\" \"<that file>\" --make-dky");
            say(L"");
        }
    }
}

static void analysisLoop()
{
    while (!g_stop) {
        if (!g_haveModulus && !g_opt.keyFolder.empty()) {
            // the folder was given but 00000000.pky is not there yet: the sample
            // has not started. hold the queue, nothing is lost.
            Sleep(50);
            continue;
        }
        fs::path file;
        {
            std::lock_guard<std::mutex> lock(g_hot);
            if (!g_hotFiles.empty()) {
                file = g_hotFiles.front();
                g_hotFiles.pop_front();
            }
        }
        if (!file.empty())
            tryKey(file);
        else
            Sleep(50);
    }
}

static void watchProcess(DWORD pid, const std::wstring& image)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h)
        return;

    fs::path rawFile = g_opt.outDir / (L"scan_" + std::to_wstring(pid) + L".raw");
    std::ofstream raw;
    openWrite(raw, rawFile);
    if (!raw) {
        CloseHandle(h);
        return;
    }

    say(L"[+] watching pid " + std::to_wstring(pid) + L", " + image);

    std::map<uint64_t, uint32_t> known;
    std::vector<unsigned char> buf;
    const size_t chunk = 1024 * 1024;
    const size_t page = 4096;

    while (!g_stop && !g_found) {
        if (GetTickCount64() > g_deadline)
            break;

        DWORD exitCode = 0;
        if (!GetExitCodeProcess(h, &exitCode) || exitCode != STILL_ACTIVE)
            break;

        MEMORY_BASIC_INFORMATION mbi;
        std::memset(&mbi, 0, sizeof(mbi));
        unsigned char* addr = nullptr;
        const uintptr_t limit =
            sizeof(void*) == 8 ? (uintptr_t)0x7FFFFFFFFFFFULL : (uintptr_t)0x7FFFFFFFULL;
        bool touched = false;

        while ((uintptr_t)addr < limit) {
            std::memset(&mbi, 0, sizeof(mbi));
            if (!VirtualQueryEx(h, addr, &mbi, sizeof(mbi)))
                break;

            unsigned char* base = (unsigned char*)mbi.BaseAddress;
            SIZE_T region = mbi.RegionSize;
            if (!region)
                break;

            bool usable = mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE &&
                          (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 &&
                          (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE |
                                          PAGE_EXECUTE_WRITECOPY)) != 0;

            if (usable) {
                SIZE_T offset = 0;
                while (offset < region) {
                    SIZE_T want = region - offset;
                    if (want > chunk)
                        want = chunk;
                    buf.resize(want);
                    SIZE_T got = 0;
                    if (ReadProcessMemory(h, base + offset, buf.data(), want, &got) && got == want) {
                        bool wrote = false;
                        for (size_t pos = 0; pos < want; pos += page) {
                            size_t span = want - pos;
                            if (span > page)
                                span = page;
                            uint64_t where = (uint64_t)(uintptr_t)(base + offset + pos);
                            uint32_t hash = pageHash(buf.data() + pos, span);
                            auto it = known.find(where);
                            if (it != known.end() && it->second == hash)
                                continue;
                            known[where] = hash;
                            raw.write((const char*)buf.data() + pos, (std::streamsize)span);
                            g_stats.bytes += span;
                            g_stats.pages++;
                            wrote = true;
                        }
                        if (wrote)
                            touched = true;
                        if (hasNeedle(buf.data(), want))
                            hotFrom(pid, buf.data(), want, L"modulus in memory");
                        else if (hasBlobMarker(buf.data(), want))
                            hotFrom(pid, buf.data(), want, L"key blob marker");
                    }
                    offset += want;
                }
            }

            unsigned char* next = base + region;
            if (next <= addr)
                break;
            addr = next;
        }

        if (touched)
            raw.flush();
        g_stats.passes++;
        Sleep(g_opt.frameMs);
    }

    raw.flush();
    raw.close();
    CloseHandle(h);

    if (g_stats.bytes > 0) {
        std::error_code sec;
        uint64_t kept = (uint64_t)fs::file_size(rawFile, sec);
        if (sec)
            kept = 0;
        say(L"[-] pid " + std::to_wstring(pid) + L" closed, " + std::to_wstring(kept / 1024) +
            L" KiB kept in " + rawFile.wstring());
    }
    else
        fs::remove(rawFile);
}

static BOOL WINAPI ctrlHandler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        g_stop = true;
        return TRUE;
    }
    return FALSE;
}

static void refreshProbes()
{
    if (g_opt.keyFolder.empty() || g_probe.size() >= 32)
        return;
    std::error_code ec;
    if (!fs::is_directory(g_opt.keyFolder, ec))
        return;
    for (const fs::directory_entry& entry : fs::recursive_directory_iterator(g_opt.keyFolder, ec)) {
        if (!entry.is_regular_file(ec))
            continue;
        std::wstring ext = entry.path().extension().wstring();
        for (wchar_t& c : ext)
            c = (wchar_t)towlower(c);
        if (ext != L".wncry")
            continue;
        bool known = false;
        for (const fs::path& p : g_probe) {
            if (p == entry.path()) {
                known = true;
                break;
            }
        }
        if (!known)
            g_probe.push_back(entry.path());
        if (g_probe.size() >= 32)
            break;
    }
}

static bool parseModulus(const fs::path& source)
{
    fs::path pky = source;
    std::error_code ec;
    if (fs::is_directory(pky, ec)) {
        for (const fs::directory_entry& entry : fs::recursive_directory_iterator(pky, ec)) {
            if (!entry.is_regular_file(ec))
                continue;
            std::wstring ext = entry.path().extension().wstring();
            for (wchar_t& c : ext)
                c = (wchar_t)towlower(c);
            if (ext == L".wncry")
                g_probe.push_back(entry.path());
            if (ext == L".pky")
                pky = entry.path();
        }
        if (fs::is_directory(pky, ec))
            return false;
    }

    std::ifstream in;
    openRead(in, pky);
    if (!in)
        return false;
    std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!parsePublicBlob(blob, g_modulus, g_exp))
        return false;

    g_haveModulus = true;
    size_t nb = (g_modulus.bitLength() + 7) / 8;
    g_modBe = g_modulus.toBytes(nb, false);
    g_modLe = g_modulus.toBytes(nb, true);
    return true;
}

int scanMain(const std::vector<std::wstring>& args)
{
    for (size_t i = 0; i < args.size(); i++) {
        const std::wstring& arg = args[i];
        if (arg == L"--pky" && i + 1 < args.size())
            g_opt.keyFolder = args[++i];
        else if (arg == L"--out" && i + 1 < args.size())
            g_opt.outDir = args[++i];
        else if (arg == L"--span" && i + 1 < args.size())
            g_opt.spanSeconds = (unsigned)_wtoi(args[++i].c_str());
        else if (arg == L"--older" && i + 1 < args.size())
            g_opt.olderSeconds = (unsigned)_wtoi(args[++i].c_str());
        else if (arg == L"--frame" && i + 1 < args.size())
            g_opt.frameMs = (unsigned)_wtoi(args[++i].c_str());
        else if (arg == L"--max-mb" && i + 1 < args.size())
            g_opt.capMb = _wtoi64(args[++i].c_str());
        else if (arg == L"--only" && i + 1 < args.size())
            g_opt.onlyName = args[++i];
        else if (arg == L"--silent")
            g_opt.silent = true;
    }

    if (g_opt.frameMs < 10)
        g_opt.frameMs = 10;

    std::error_code ec;
    fs::create_directories(g_opt.outDir, ec);
    if (!g_opt.keyFolder.empty()) {
        if (parseModulus(g_opt.keyFolder)) {
            say(L"[*] modulus loaded, " + std::to_wstring(g_modulus.bitLength()) + L" bits, " +
                std::to_wstring(g_probe.size()) + L" encrypted files for the check");
        } else {
            say(L"[*] no 00000000.pky in " + g_opt.keyFolder.wstring() + L" yet, will pick it up");
            say(L"    as soon as the sample writes it");
        }
    } else {
        say(L"[*] no --pky given, hunting for any key blob that turns up");
    }

    raisePrivilege();
    SetConsoleCtrlHandler(ctrlHandler, TRUE);

    g_deadline = g_opt.spanSeconds ? GetTickCount64() + g_opt.spanSeconds * 1000ull : (uint64_t)-1;

    say(L"[*] output folder " + fs::absolute(g_opt.outDir, ec).wstring());
    say(L"[*] frame " + std::to_wstring(g_opt.frameMs) + L" ms, capture limit " +
        std::to_wstring(g_opt.capMb) + L" MiB");
    say(L"[*] start the sample now, the scanner is running");

    std::thread analyst(analysisLoop);

    std::set<DWORD> seen;
    std::vector<std::thread> workers;
    FILETIME started;
    GetSystemTimeAsFileTime(&started);
    uint64_t startTicks = fileTicks(started);
    uint64_t lastReport = GetTickCount64();
    DWORD self = GetCurrentProcessId();

    uint64_t nextPkyCheck = 0;
    uint64_t nextProbeCheck = 0;

    while (!g_stop && !g_found) {
        uint64_t now = GetTickCount64();
        if (now > g_deadline)
            break;

        if (!g_opt.keyFolder.empty() && now >= nextPkyCheck) {
            nextPkyCheck = now + 500;
            if (!g_haveModulus && parseModulus(g_opt.keyFolder)) {
                say(L"[*] modulus picked up, " + std::to_wstring(g_modulus.bitLength()) + L" bits, " +
                    std::to_wstring(g_probe.size()) + L" encrypted files for the check");
            }
        }
        if (now >= nextProbeCheck) {
            nextProbeCheck = now + 2000;
            refreshProbes();
        }

        DWORD ids[4096];
        DWORD needed = 0;
        if (EnumProcesses(ids, sizeof(ids), &needed)) {
            DWORD count = needed / sizeof(DWORD);
            for (DWORD k = 0; k < count; k++) {
                DWORD pid = ids[k];
                if (!pid || pid == self || pid == 4 || seen.count(pid))
                    continue;

                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (!h)
                    continue;

                wchar_t path[MAX_PATH * 2] = { 0 };
                DWORD size = (DWORD)(sizeof(path) / sizeof(path[0]));
                QueryFullProcessImageNameW(h, 0, path, &size);

                FILETIME created;
                FILETIME finished;
                FILETIME kernelTime;
                FILETIME userTime;
                uint64_t born = 0;
                if (GetProcessTimes(h, &created, &finished, &kernelTime, &userTime))
                    born = fileTicks(created);
                CloseHandle(h);

                if (!born || born + g_opt.olderSeconds * 10000000ull < startTicks) {
                    seen.insert(pid);
                    continue;
                }

                std::wstring image(path);
                std::wstring file = lowerFile(image);
                if (!g_opt.onlyName.empty()) {
                    std::wstring want = g_opt.onlyName;
                    for (wchar_t& c : want)
                        if (c >= L'A' && c <= L'Z')
                            c = (wchar_t)(c - L'A' + L'a');
                    if (file != want) {
                        seen.insert(pid);
                        continue;
                    }
                }

                static const wchar_t* skip[] = { L"system", L"smss.exe", L"csrss.exe", L"wininit.exe",
                                                 L"winlogon.exe", L"services.exe", L"lsass.exe",
                                                 L"svchost.exe", L"conhost.exe", L"dwm.exe",
                                                 L"explorer.exe", L"spoolsv.exe", L"searchindexer.exe",
                                                 L"taskhost.exe", L"taskhostw.exe", nullptr };
                bool core = false;
                for (int s = 0; skip[s]; s++)
                    if (file == skip[s])
                        core = true;
                if (core) {
                    seen.insert(pid);
                    continue;
                }

                seen.insert(pid);
                g_stats.processes++;
                workers.push_back(std::thread(watchProcess, pid, image));
            }
        }

        now = GetTickCount64();
        if (now - lastReport >= 1000) {
            lastReport = now;
            if (!g_opt.silent)
                say(L"[*] watched " + std::to_wstring((uint64_t)g_stats.processes.load()) +
                    L", passes " + std::to_wstring((uint64_t)g_stats.passes.load()) + L", pages " +
                    std::to_wstring((uint64_t)g_stats.pages.load()) + L", " +
                    std::to_wstring((uint64_t)g_stats.bytes.load() / (1024 * 1024)) + L" MiB, hot " +
                    std::to_wstring((uint64_t)g_stats.hits.load()));
        }

        if (g_stats.bytes.load() > g_opt.capMb * 1024ull * 1024ull) {
            say(L"[*] capture limit reached, stopping");
            break;
        }

        Sleep(120);
    }

    g_stop = true;
    for (std::thread& t : workers)
        if (t.joinable())
            t.join();
    if (analyst.joinable())
        analyst.join();

    say(L"");
    say(L"[*] done: " + std::to_wstring((uint64_t)g_stats.processes.load()) + L" process(es), " +
        std::to_wstring((uint64_t)g_stats.bytes.load() / (1024 * 1024)) + L" MiB captured, " +
        std::to_wstring((uint64_t)g_stats.hits.load()) + L" hot block(s)");

    if (g_found.load()) {
        say(L"[+] key is in " + (g_opt.outDir / L"key.bin").wstring());
        return 0;
    }

    say(L"[-] the key was not rebuilt during this run");
    say(L"    captures are in " + g_opt.outDir.wstring() + L", feed the biggest scan_*.raw to wannasmile:");
    say(L"    wannasmile.exe \"<folder>\" \"<scan_*.raw>\" --make-dky");
    return 1;
}

int wmain(int argc, wchar_t** argv)
{
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; i++)
        args.push_back(argv[i]);

    for (const std::wstring& arg : args) {
        if (arg == L"--help" || arg == L"-h") {
            say(L"");
            say(L"  wannascan 2.1.0");
            say(L"  live RAM scanner for the WannaCry folder key");
            say(L"  run it as administrator before the sample, then start the sample");
            say(L"");
            say(L"  usage: wannascan.exe [options]");
            say(L"");
            say(L"    --pky <folder>   folder with 00000000.pky and the encrypted files,");
            say(L"                     the scanner checks every key it meets against them");
            say(L"    --out <dir>      where to keep captures (default .\\scan)");
            say(L"    --span <sec>     stop after this many seconds, default until killed");
            say(L"    --frame <ms>     pause between passes over each process (default 40)");
            say(L"    --older <sec>    also watch processes started this long before the start (default 2)");
            say(L"    --max-mb <n>     stop after this much raw memory is saved (default 1024)");
            say(L"    --only <name>    watch a single image name");
            say(L"    --silent         no periodic status lines");
            say(L"    --help");
            say(L"");
            return 0;
        }
    }

    say(L"");
    say(L"  wannascan 2.1.0");
    say(L"  live RAM scanner for the WannaCry folder key");
    say(L"");
    return scanMain(args);
}
