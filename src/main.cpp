#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

#include "bigint.h"
#include "clean.h"
#include "gui.h"
#include "smart.h"
#include "grab.h"
#include "procdump.h"
#include "recover.h"

namespace fs = std::filesystem;

static void out(const std::wstring& text);
static void line(const std::wstring& text);


static bool askYes(const std::wstring& question)
{
    out(question + L" [y/N] ");
    std::wstring answer;
    std::getline(std::wcin, answer);
    return !answer.empty() && (answer[0] == L'y' || answer[0] == L'Y');
}

static void cleanLog(const std::wstring& text)
{
    line(text);
}

static const wchar_t* kVersion = L"wannasmile 2.1.0";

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
    std::fflush(stdout);
}

static void line(const std::wstring& text = L"")
{
    out(text + L"\n");
}

static std::wstring lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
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

static void huntProgress(uint64_t done, uint64_t total)
{
    if (!total)
        return;
    static unsigned last = 0;
    unsigned pct = (unsigned)(done * 100 / total);
    if (pct == last || pct % 5)
        return;
    last = pct;
    line(L"    searched " + std::to_wstring(pct) + L" % of the image");
}

static bool recoverKey(const ScanResult& scan, const std::string& memdumpPath, uint64_t maxIter,
                       bool anyKey, bool primeHunt, RsaKey& key)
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
        Big wantE(65537);
        bool haveWant = false;
        if (!scan.pky.empty()) {
            std::ifstream in;
            openRead(in, scan.pky.front());
            std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                           std::istreambuf_iterator<char>());
            haveWant = parsePublicBlob(blob, want, wantE);
        }
        std::string where;
        CarveInfo info;
        const std::vector<fs::path>* probe = scan.encrypted.empty() ? nullptr : &scan.encrypted;
        if (carvePrivateKey(memdumpPath, probe ? nullptr : (haveWant ? &want : nullptr), key, where,
                            &info, probe)) {
            key.source = where;
            if (probe)
                line(L"[+] private key carved from memory image, it unwraps the files");
            else
                line(L"[+] private key carved from memory image");
            return true;
        }

        line(L"[-] no usable key in the memory image");
        std::wstring size;
        if (info.bytes >= 1024 * 1024)
            size = std::to_wstring(info.bytes / (1024 * 1024)) + L" MiB";
        else
            size = std::to_wstring(info.bytes / 1024) + L" KiB";
        line(L"    image: " + size + L", " +
             std::to_wstring(info.markers) + L" RSA2 markers, " + std::to_wstring(info.parsed) +
             L" parseable blobs, " + std::to_wstring(info.valid) + L" valid keys");
        if (info.markers == 0) {
            line(L"    this does not look like a Windows memory image at all");
            line(L"    check that the file is the .vmem taken after the infection");
        } else if (info.foreign > 0 && probe) {
            line(L"    " + std::to_wstring(info.valid) +
                 L" valid key(s) in the image, but none of them unwraps the key blob of these files");
            line(L"    so either the image was taken on another machine or the files came from elsewhere");
            std::wstring seed(info.foreignN.begin(), info.foreignN.end());
            if (seed.size() > 24)
                seed = seed.substr(0, 24) + L"...";
            line(L"    first unrelated key at " +
                 std::wstring(info.foreignAt.begin(), info.foreignAt.end()) + L", n = " + seed);
        } else if (info.foreign > 0) {
            std::wstring seed(info.foreignN.begin(), info.foreignN.end());
            if (seed.size() > 24)
                seed = seed.substr(0, 24) + L"...";
            line(L"    a valid private key was found at " +
                 std::wstring(info.foreignAt.begin(), info.foreignAt.end()) +
                 L" but it belongs to another modulus (n = " + seed + L")");
            line(L"    00000000.pky in this folder is a different key, so it was skipped");
            if (!anyKey)
                line(L"    rerun with --any-key to use the key from the image anyway");
        } else if (info.valid == 0) {
            line(L"    key blobs are present but none of them is a usable private key");
            line(L"    the ransomware process was probably gone when the image was taken");
        }

        if (haveWant) {
            line(L"[*] looking for the prime factors of the folder key in the image");
            HuntInfo hunt;
            std::string at;
            if (huntPrimes(memdumpPath, want, wantE, probe, key, at, &hunt, primeHunt,
                           huntProgress)) {
                key.source = at;
                line(L"[+] prime factors found, the key unwraps the files");
                return true;
            }
            if (hunt.hits == 0) {
                line(L"    the modulus of the folder key does not appear in this image at all");
                line(L"    the ransomware process was not running when the image was taken");
                line(L"    take the snapshot while it is still encrypting, then run this again");
            } else {
                line(L"    the modulus appears " + std::to_wstring(hunt.hits) +
                     L" time(s), for example " + std::wstring(hunt.firstHit.begin(), hunt.firstHit.end()));
                line(L"    but its primes are not around it, so they were already wiped");
                if (!primeHunt)
                    line(L"    rerun with --prime-hunt to sweep the whole image (takes minutes)");
            }
        }

        if (anyKey && info.valid > 0) {
            std::string retry;
            if (carvePrivateKey(memdumpPath, nullptr, key, retry, nullptr, nullptr)) {
                key.source = retry + " (foreign modulus, forced)";
                line(L"[+] taking the private key from the image without matching the folder key");
                return true;
            }
        }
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

static void dumpTick(unsigned seconds)
{
    if (seconds % 5)
        return;
    line(L"    waiting for the process, " + std::to_wstring(seconds) + L" s");
}

static void grabTick(unsigned pass, uint64_t bytes)
{
    if (pass == 0 || pass % 20)
        return;
    line(L"    pass " + std::to_wstring(pass) + L", captured " +
         std::to_wstring(bytes / 1024) + L" KiB");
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
    line(L"    --write-dky        save the recovered key as 00000000.dky for the decryptor UI");
    line(L"    --make-dky         only build and check 00000000.dky, no decryption");
    line(L"    --any-key          accept a memory key that does not match 00000000.pky");
    line(L"    --prime-hunt       search the whole image for the primes, slow but thorough");
    line(L"    --dump-process <names>  wait for those processes and write their memory, comma separated");
    line(L"    --delay <sec>      how long to wait after the process starts (default 10)");
    line(L"    --dump-out <file>  where to write the process memory");
    line(L"    --grab             watch the process and save the moment its key appears");
    line(L"    --grab-key <folder>  only that key, the folder with 00000000.pky");
    line(L"    --process <name>   limit --grab to that process, otherwise all are watched");
    line(L"    --span <sec>       keep watching this long after the first hit (default 30)");
    line(L"    --gui              open the window with drag and drop");
    line(L"    --budget <sec>     time limit for the automatic search (default 900)");
    line(L"    --help");
    line(L"");
    line(L"  tip: you can drag a folder or a .WNCRY file onto the exe");
    line(L"  tip: a key captured by wannascan goes in as a second argument:");
    line(L"       wannasmile.exe <folder> key.bin --make-dky");
    line(L"");
}

int wmain(int argc, wchar_t** argv)
{
    SetConsoleTitleW(L"wannasmile");
    printBanner();

    fs::path root;
    fs::path outDir;
    std::string memdump;
    std::vector<fs::path> targets;
    bool guiMode = false;
    unsigned budget = 900;
    std::vector<std::wstring> dumpNames;
    fs::path grabKeyPath;
    bool grabMode = false;
    unsigned grabSpan = 30;
    fs::path dumpOut;
    unsigned dumpDelay = 10;
    bool anyKey = false;
    bool primeHunt = false;
    bool writeDky = false;
    bool makeDky = false;
    bool sawMaxIter = false;
    bool clean = false;
    bool dryRun = false;
    bool force = false;
    uint64_t maxIter = 4000000;

    for (int i = 1; i < argc; i++) {
        std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h") {
            usage();
            return 0;
        } else if (arg == L"--make-dky") {
            makeDky = true;
        } else if (arg == L"--gui") {
            guiMode = true;
        } else if (arg == L"--budget" && i + 1 < argc) {
            budget = (unsigned)_wtoi(argv[++i]);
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
        } else if (arg == L"--any-key") {
            anyKey = true;
        } else if (arg == L"--prime-hunt") {
            primeHunt = true;
        } else if (arg == L"--write-dky") {
            writeDky = true;
        } else if (arg == L"--dump-process" && i + 1 < argc) {
            std::wstring list = argv[++i];
            std::wstring cur;
            for (size_t k = 0; k <= list.size(); k++) {
                wchar_t ch = k < list.size() ? list[k] : L',';
                if (ch == L',' || ch == L';' || ch == L' ') {
                    if (!cur.empty())
                        dumpNames.push_back(cur);
                    cur.clear();
                } else {
                    cur.push_back(ch);
                }
            }
        } else if (arg == L"--grab") {
            grabMode = true;
        } else if (arg == L"--grab-key" && i + 1 < argc) {
            grabKeyPath = argv[++i];
            grabMode = true;
        } else if (arg == L"--process" && i + 1 < argc) {
            std::wstring one = argv[++i];
            if (!one.empty())
                dumpNames.push_back(one);
        } else if (arg == L"--span" && i + 1 < argc) {
            grabSpan = (unsigned)_wtoi(argv[++i]);
        } else if (arg == L"--dump-out" && i + 1 < argc) {
            dumpOut = argv[++i];
        } else if (arg == L"--delay" && i + 1 < argc) {
            dumpDelay = (unsigned)_wtoi(argv[++i]);
        } else if (arg == L"--max-iter" && i + 1 < argc) {
            maxIter = _wcstoui64(argv[++i], nullptr, 10);
            sawMaxIter = true;
        } else {
            if (root.empty())
                root = arg;
            targets.push_back(arg);
        }
    }

    if (grabMode) {
        if (dumpOut.empty())
            dumpOut = L"grabbed-memory.bin";

        Big want;
        Big wantE(65537);
        if (!grabKeyPath.empty()) {
            fs::path pkyFile = grabKeyPath;
            std::error_code gec;
            if (fs::is_directory(grabKeyPath, gec)) {
                ScanResult found = scanTree(grabKeyPath);
                if (!found.pky.empty())
                    pkyFile = found.pky.front();
            }
            if (fs::is_regular_file(pkyFile, gec)) {
                std::ifstream in;
                openRead(in, pkyFile);
                std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                               std::istreambuf_iterator<char>());
                if (parsePublicBlob(blob, want, wantE))
                    line(L"[*] key to look for: " + std::to_wstring(want.bitLength()) + L" bits  (" +
                         pkyFile.wstring() + L")");
            }
        }
        if (want.isZero())
            line(L"[*] no key file given, any private key blob will be captured");

        if (dumpNames.empty())
            line(L"[*] watching every process that is not a core system one, run the ransomware now");
        else
            line(L"[*] watching " + dumpNames.front() + L", run the ransomware now");

        uint64_t written = 0;
        unsigned passes = 0;
        std::vector<GrabHit> hits;
        std::wstring error;
        if (!grabMemory(dumpNames, want, dumpDelay, dumpOut, grabSpan, written, passes, hits, error,
                        grabTick)) {
            line(L"[-] " + error);
            return 3;
        }

        line(L"");
        line(L"[+] captured " + std::to_wstring(written / 1024) + L" KiB in " +
             std::to_wstring(passes) + L" passes");
        for (const GrabHit& hit : hits)
            line(L"    from " + hit.label + L", " + std::to_wstring(hit.bytes / 1024) + L" KiB");
        line(L"[+] written to " + fs::absolute(dumpOut).wstring());
        line(L"");
        line(L"    now check it with:");
        line(L"    wannasmile.exe <folder> --memdump \"" + fs::absolute(dumpOut).wstring() +
             L"\" --out <folder>\\restored");
        return 0;
    }

    if (!dumpNames.empty()) {
        if (dumpOut.empty())
            dumpOut = L"process-memory.dmp";
        std::wstring list;
        for (size_t i = 0; i < dumpNames.size(); i++) {
            if (i)
                list += L", ";
            list += dumpNames[i];
        }
        line(L"[*] waiting for " + list + L", run the ransomware now");

        std::vector<DumpResult> results;
        std::wstring error;
        if (!dumpProcesses(dumpNames, dumpDelay, dumpOut, results, error, dumpTick)) {
            line(L"[-] " + error);
            return 3;
        }

        line(L"");
        for (const DumpResult& r : results)
            line(L"[+] " + r.name + L": " + fs::absolute(r.file).wstring() + L", " +
                 std::to_wstring(r.bytes / (1024 * 1024)) + L" MiB");
        line(L"");
        line(L"    copy the files to the host and check them with:");
        for (const DumpResult& r : results)
            line(L"    wannasmile.exe <folder> --memdump \"" + fs::absolute(r.file).wstring() +
                 L"\" --out <folder>\\restored");
        return 0;
    }

    if (guiMode) {
        if (HWND console = GetConsoleWindow())
            ShowWindow(console, SW_HIDE);
        return runGui(GetModuleHandleW(nullptr), targets);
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

    bool legacy = !memdump.empty() || grabMode || !dumpNames.empty() || !dumpOut.empty() ||
                  primeHunt || anyKey || writeDky || sawMaxIter;

    if (!legacy) {
        if (targets.empty() && !root.empty())
            targets.push_back(root);

        SmartOptions options;
        options.dkyOnly = makeDky;
        options.cleanAfter = clean && !dryRun && !makeDky;
        options.force = force;
        options.budgetSeconds = budget;
        if (!outDir.empty())
            options.outDir = outDir;

        SmartReport report = runSmart(targets, options, cleanLog);

        std::error_code sec;
        fs::path cleanRoot = targets.empty() ? root : targets.front();
        if (!fs::is_directory(cleanRoot, sec))
            cleanRoot = cleanRoot.parent_path();

        if (clean && dryRun) {
            line(L"");
            runCleanup(cleanRoot, false, cleanLog);
        } else if (report.decrypted > 0 && !clean) {
            line(L"");
            if (askYes(L"Remove the malware from this machine now?"))
                runCleanup(cleanRoot, true, cleanLog);
        }

        line(L"");
        line(L"[*] " + report.headline);
        for (const std::wstring& note : report.advice)
            line(L"    " + note);
        line(L"");
        if (report.decrypted > 0 || (makeDky && report.keyFound))
            return 0;
        return 1;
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
            runCleanup(root, !dryRun, cleanLog);
        } else if (askYes(L"Search the whole folder for leftover malware artifacts?")) {
            runCleanup(root, !dryRun, cleanLog);
        }
        return 1;
    }

    RsaKey key;
    bool haveKey = recoverKey(scan, memdump, maxIter, anyKey, primeHunt, key);
    if (haveKey && writeDky && !scan.pky.empty()) {
        std::vector<unsigned char> blob;
        if (serializePrivateBlob(key, blob)) {
            fs::path dky = scan.pky.front();
            dky.replace_extension(L".dky");
            std::ofstream out;
            openWrite(out, dky);
            out.write((const char*)blob.data(), (std::streamsize)blob.size());
            out.close();
            line(L"[+] " + dky.wstring() + L" written, the original decryptor will take it");
        } else {
            line(L"[!] the recovered key could not be written as a key blob");
        }
    }
    if (!haveKey) {
        line(L"");
        line(L"[!] no key could be recovered from this machine.");
        line(L"    The private key exists only in the RAM of the infected computer:");
        line(L"    - take a memory image before rebooting and rerun with --memdump image.raw");
        line(L"    - look for 00000000.dky in shadow copies, pagefile.sys, hiberfil.sys");
        line(L"    - keys created by Windows 8 and newer cannot be recovered at all");
        if (askYes(L"Remove the malware anyway?")) {
            runCleanup(root, !dryRun, cleanLog);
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
        runCleanup(root, !dryRun, cleanLog);
    } else if (askYes(L"\nRemove the ransomware from this machine now?")) {
        runCleanup(root, !dryRun, cleanLog);
    } else {
        line(L"\nCleanup skipped. Run again with --clean to remove the malware.");
    }

    line(L"");
    return okCount > 0 ? 0 : 1;
}
