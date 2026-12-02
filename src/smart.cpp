#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "bigint.h"
#include "clean.h"
#include "recover.h"
#include "smart.h"

namespace fs = std::filesystem;

static SmartLog g_log;
static uint64_t g_lastPrint = 0;

static void say(const std::wstring& text)
{
    if (g_log)
        g_log(text);
}

static std::wstring lowerText(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

static std::wstring extOf(const fs::path& p)
{
    return lowerText(p.extension().wstring());
}

static bool looksLikeImage(const fs::path& p)
{
    std::wstring ext = extOf(p);
    static const wchar_t* list[] = { L".dmp", L".raw", L".vmem", L".bin", L".img",
                                     L".mem", L".dump", L".core", L".sys", L".vmss", nullptr };
    for (int i = 0; list[i]; i++)
        if (ext == list[i])
            return true;
    return false;
}

static std::wstring sizeText(uint64_t bytes)
{
    if (bytes >= 1024ull * 1024 * 1024)
        return std::to_wstring(bytes / (1024ull * 1024 * 1024)) + L" GiB";
    if (bytes >= 1024 * 1024)
        return std::to_wstring(bytes / (1024 * 1024)) + L" MiB";
    return std::to_wstring(bytes / 1024) + L" KiB";
}


static void throttle(const std::wstring& text)
{
    uint64_t now = GetTickCount64();
    if (now - g_lastPrint < 700)
        return;
    g_lastPrint = now;
    say(text);
}

static void fermatTick(uint64_t done, uint64_t total)
{
    throttle(L"    checked " + std::to_wstring(done) + L" of " + std::to_wstring(total));
}

static void huntTick(uint64_t done, uint64_t total)
{
    if (!total)
        return;
    throttle(L"    swept " + std::to_wstring(done * 100 / total) + L" % of the image");
}

static void mergeInto(ScanResult& into, const ScanResult& one)
{
    for (const fs::path& p : one.pky)
        if (std::find(into.pky.begin(), into.pky.end(), p) == into.pky.end())
            into.pky.push_back(p);
    for (const fs::path& p : one.dky)
        if (std::find(into.dky.begin(), into.dky.end(), p) == into.dky.end())
            into.dky.push_back(p);
    for (const fs::path& p : one.eky)
        if (std::find(into.eky.begin(), into.eky.end(), p) == into.eky.end())
            into.eky.push_back(p);
    for (const fs::path& p : one.encrypted) {
        if (std::find(into.encrypted.begin(), into.encrypted.end(), p) == into.encrypted.end()) {
            into.encrypted.push_back(p);
            into.encBytes += fs::file_size(p);
        }
    }
}

static bool readBlob(const fs::path& file, std::vector<unsigned char>& blob)
{
    std::ifstream in;
    openRead(in, file);
    if (!in)
        return false;
    blob.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return !blob.empty();
}

static void addParentKeys(const fs::path& start, ScanResult& into)
{
    fs::path dir = start;
    for (int level = 0; level < 3; level++) {
        std::error_code ec;
        if (!dir.has_parent_path())
            return;
        dir = dir.parent_path();
        if (dir == dir.parent_path())
            return;
        fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec);
        if (ec)
            continue;
        for (const fs::directory_entry& entry : it) {
            if (!entry.is_regular_file(ec))
                continue;
            std::wstring ext = extOf(entry.path());
            if (ext == L".pky" || ext == L".dky" || ext == L".eky") {
                ScanResult single = scanTree(dir);
                mergeInto(into, single);
                return;
            }
        }
    }
}

static void collectImages(const std::vector<fs::path>& roots, std::vector<fs::path>& images)
{
    std::map<uint64_t, fs::path> found;
    for (const fs::path& root : roots) {
        std::error_code ec;
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
        if (ec)
            continue;
        int guard = 0;
        for (const fs::directory_entry& entry : it) {
            if (++guard > 200000)
                break;
            std::error_code sec;
            if (!entry.is_regular_file(sec))
                continue;
            if (!looksLikeImage(entry.path()))
                continue;
            uint64_t size = entry.file_size(sec);
            if (sec || size < 2ull * 1024 * 1024)
                continue;
            found[size] = entry.path();
        }
    }

    std::vector<std::pair<uint64_t, fs::path>> ordered(found.begin(), found.end());
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    for (size_t i = 0; i < ordered.size() && i < 10; i++)
        images.push_back(ordered[i].second);
}

static void collectSystemImages(const std::vector<fs::path>& roots, std::vector<fs::path>& images)
{
    std::set<fs::path> drives;
    for (const fs::path& root : roots)
        drives.insert(root.root_path());

    for (const fs::path& drive : drives) {
        for (const wchar_t* name : { L"pagefile.sys", L"hiberfil.sys", L"swapfile.sys" }) {
            fs::path candidate = drive / name;
            std::error_code ec;
            if (!fs::is_regular_file(candidate, ec))
                continue;
            std::ifstream probe;
            openRead(probe, candidate);
            if (!probe)
                continue;
            images.push_back(candidate);
        }
    }
}

static void checkDky(const fs::path& dky, const RsaKey& key, const std::vector<fs::path>& files)
{
    std::vector<unsigned char> back;
    if (!readBlob(dky, back)) {
        say(L"[!] " + dky.wstring() + L" cannot be read back");
        return;
    }

    RsaKey parsed;
    if (!parsePrivateBlob(back, parsed) || !parsed.valid()) {
        say(L"[!] " + dky.wstring() + L" was written but does not parse as a key blob");
        return;
    }

    std::wstring verdict = L"    " + std::to_wstring(back.size()) + L" bytes, ";
    verdict += (parsed.n == key.n) ? L"reads back as the same key" : L"reads back as another key";
    say(verdict);

    if (files.empty())
        return;
    if (keyFitsAny(files, parsed))
        say(L"    it opens the encrypted files, this is the dky the decryptor wants");
    else
        say(L"[!] it does not open these files, the key belongs to something else");
}

static bool takeKnownKey(const std::vector<fs::path>& dkyFiles, const std::vector<fs::path>& files,
                         RsaKey& key, std::wstring& source)
{
    for (const fs::path& dky : dkyFiles) {
        std::vector<unsigned char> blob;
        if (!readBlob(dky, blob))
            continue;
        RsaKey candidate;
        if (!parsePrivateBlob(blob, candidate) || !candidate.valid())
            continue;
        if (!files.empty() && !keyFitsAny(files, candidate))
            continue;
        key = candidate;
        key.source = "00000000.dky";
        source = dky.wstring();
        return true;
    }
    return false;
}

static bool scanImage(const fs::path& image, const Big& want, const Big& wantE, bool haveWant,
                      const std::vector<fs::path>& files, bool deep, RsaKey& key,
                      std::wstring& source, bool& sawModulus)
{
    std::error_code ec;
    uint64_t size = fs::file_size(image, ec);
    say(L"[*] image " + image.wstring() + L", " + sizeText(ec ? 0 : size));

    CarveInfo info;
    std::string where;
    if (carvePrivateKey(image, nullptr, key, where, &info, files.empty() ? nullptr : &files)) {
        key.source = where;
        source = image.wstring() + L" (" + std::wstring(where.begin(), where.end()) + L")";
        say(L"    private key blob found, it fits the files");
        return true;
    }

    say(L"    blobs: " + std::to_wstring(info.markers) + L" markers, " +
        std::to_wstring(info.parsed) + L" parsed, " + std::to_wstring(info.valid) + L" usable");

    if (!haveWant)
        return false;

    HuntInfo hunt;
    std::string found;
    if (huntPrimes(image, want, wantE, files.empty() ? nullptr : &files, key, found, &hunt, false,
                   huntTick)) {
        key.source = found;
        source = image.wstring() + L" (primes)";
        say(L"    prime factors found next to the modulus");
        return true;
    }
    if (hunt.hits)
        sawModulus = true;

    say(L"    modulus appears " + std::to_wstring(hunt.hits) + L" time(s), primes are not around it");

    if (!deep)
        return false;

    say(L"    sweeping the whole image, this takes minutes");
    HuntInfo deepInfo;
    if (huntPrimes(image, want, wantE, files.empty() ? nullptr : &files, key, found, &deepInfo,
                   true, huntTick)) {
        key.source = found;
        source = image.wstring() + L" (primes, full sweep)";
        say(L"    prime factors found by the full sweep");
        return true;
    }
    return false;
}

SmartReport runSmart(const std::vector<fs::path>& targets, const SmartOptions& options,
                     const SmartLog& log)
{
    g_log = log;
    g_lastPrint = 0;
    SmartReport report;

    std::vector<fs::path> roots;
    std::vector<fs::path> images;
    std::vector<fs::path> keys;
    ScanResult scan;
    uint64_t deadline = GetTickCount64() + options.budgetSeconds * 1000ull;

    for (const fs::path& target : targets) {
        std::error_code ec;
        if (!fs::exists(target, ec))
            continue;
        if (fs::is_directory(target, ec)) {
            roots.push_back(fs::absolute(target, ec));
            continue;
        }
        std::wstring ext = extOf(target);
        std::error_code sec;
        uint64_t size = fs::file_size(target, sec);

        // a small file that parses as a CryptoAPI private key blob is a key,
        // not a memory image: this is the key.bin the scanner hands over
        if (!sec && size >= 128 && size <= 8192) {
            std::vector<unsigned char> probe;
            RsaKey candidate;
            if (readBlob(target, probe) && parsePrivateBlob(probe, candidate) && candidate.valid()) {
                keys.push_back(fs::absolute(target, ec));
                roots.push_back(fs::absolute(target.parent_path(), ec));
                continue;
            }
        }

        if (ext == L".wncry" || ext == L".wncryt" || ext == L".pky" || ext == L".dky" ||
            ext == L".eky") {
            roots.push_back(fs::absolute(target.parent_path(), ec));
        } else if (looksLikeImage(target) || (!sec && size > 4ull * 1024 * 1024)) {
            images.push_back(fs::absolute(target, ec));
        } else {
            roots.push_back(fs::absolute(target.parent_path(), ec));
        }
    }

    std::sort(roots.begin(), roots.end());
    roots.erase(std::unique(roots.begin(), roots.end()), roots.end());

    if (roots.empty() && images.empty()) {
        report.headline = L"no usable path was given";
        report.advice.push_back(L"drag a folder with encrypted files onto the program");
        return report;
    }
    if (roots.empty()) {
        for (const fs::path& image : images) {
            std::error_code ec;
            roots.push_back(image.parent_path());
        }
    }

    for (const fs::path& root : roots) {
        ScanResult one = scanTree(root);
        mergeInto(scan, one);
    }
    if (scan.pky.empty())
        addParentKeys(roots.front(), scan);

    say(L"");

    std::vector<fs::path> extra;
    collectImages(roots, extra);
    for (const fs::path& item : extra)
        if (std::find(images.begin(), images.end(), item) == images.end())
            images.push_back(item);

    std::vector<fs::path> systemImages;
    collectSystemImages(roots, systemImages);
    for (const fs::path& item : systemImages)
        if (std::find(images.begin(), images.end(), item) == images.end())
            images.push_back(item);

    say(L"[*] folders: " + std::to_wstring(roots.size()) + L", encrypted files: " +
        std::to_wstring(scan.encrypted.size()) + L", " + sizeText(scan.encBytes));
    say(L"[*] key files: " + std::to_wstring(scan.pky.size()) + L" pky, " +
        std::to_wstring(scan.dky.size()) + L" dky, " + std::to_wstring(scan.eky.size()) + L" eky");
    say(L"[*] memory images to try: " + std::to_wstring(images.size()) +
        L", time budget " + std::to_wstring(options.budgetSeconds) + L" s");

    std::error_code oec;
    report.outDir = options.outDir.empty() ? (roots.front() / L"restored") : options.outDir;

    if (scan.encrypted.empty()) {
        report.headline = L"no encrypted files found, nothing to decrypt";
        say(L"[!] " + report.headline);
        if (options.cleanAfter) {
            say(L"");
            runCleanup(roots.front(), true, log);
        }
        return report;
    }

    Big want, wantE(65537);
    bool haveWant = false;
    std::vector<unsigned char> pubBlob;
    if (!scan.pky.empty() && readBlob(scan.pky.front(), pubBlob))
        haveWant = parsePublicBlob(pubBlob, want, wantE);

    RsaKey key;
    std::wstring source;
    bool sawModulus = false;

    say(L"");
    if (!keys.empty()) {
        say(L"[*] step 0: private key given on the command line");
        for (const fs::path& keyFile : keys) {
            std::vector<unsigned char> blob;
            if (!readBlob(keyFile, blob))
                continue;
            RsaKey candidate;
            if (!parsePrivateBlob(blob, candidate) || !candidate.valid())
                continue;
            if (!keyFitsAny(scan.encrypted, candidate)) {
                say(L"[!] " + keyFile.wstring() + L" does not open these files");
                continue;
            }
            key = candidate;
            key.source = "key.bin";
            source = keyFile.wstring();
            report.keyFound = true;
            say(L"[+] key taken from " + source + L", it opens the encrypted files");
            break;
        }
    }

    if (!report.keyFound) {
        say(L"[*] step 1: keys that are already on disk");
    }
    if (!report.keyFound && takeKnownKey(scan.dky, scan.encrypted, key, source)) {
        report.keyFound = true;
        say(L"[+] key taken from " + source);
    }

    if (!report.keyFound && !images.empty()) {
        say(L"");
        say(L"[*] step 2: memory images and dumps");
        for (const fs::path& image : images) {
            if (GetTickCount64() > deadline) {
                say(L"[!] time budget is over, stopping the image search");
                break;
            }
            uint64_t left = deadline > GetTickCount64() ? deadline - GetTickCount64() : 0;
            bool deep = left > 120000;
            if (scanImage(image, want, wantE, haveWant, scan.encrypted, deep, key, source,
                          sawModulus)) {
                report.keyFound = true;
                break;
            }
        }
    }

    if (!report.keyFound && haveWant) {
        say(L"");
        say(L"[*] step 3: factorisation of the folder key");
        for (const fs::path& pky : scan.pky) {
            if (GetTickCount64() > deadline) {
                say(L"[!] time budget is over");
                break;
            }
            Big n, e;
            std::vector<unsigned char> blob;
            if (!readBlob(pky, blob) || !parsePublicBlob(blob, n, e))
                continue;
            say(L"    " + pky.wstring() + L", " + std::to_wstring(n.bitLength()) + L" bits");
            Big p, q;
            uint64_t fermatStart = GetTickCount64();
            bool weak = fermatFactor(n, 4000000, p, q, fermatTick);
            uint64_t fermatSpent = GetTickCount64() - fermatStart;
            if (weak) {
                RsaKey candidate;
                if (makeKeyFromPrimes(p, q, e, candidate) && keyFitsAny(scan.encrypted, candidate)) {
                    key = candidate;
                    key.source = "fermat";
                    source = pky.wstring() + L" (fermat)";
                    report.keyFound = true;
                    say(L"[+] key recovered by factorisation");
                    break;
                }
            }
            uint64_t now = GetTickCount64();
            if (now > deadline) {
                say(L"    time budget is over, leaving the key search here");
                continue;
            }
            uint64_t limit = (deadline - now) * 4000000ull / (fermatSpent ? fermatSpent : 1);
            if (limit > 20000000ull)
                limit = 20000000ull;
            if (limit < 2000000ull)
                limit = 2000000ull;
            say(L"    longer search, up to " + std::to_wstring(limit) + L" steps");
            if (fermatFactor(n, limit, p, q, fermatTick)) {
                RsaKey candidate;
                if (makeKeyFromPrimes(p, q, e, candidate) && keyFitsAny(scan.encrypted, candidate)) {
                    key = candidate;
                    key.source = "fermat";
                    source = pky.wstring() + L" (fermat)";
                    report.keyFound = true;
                    say(L"[+] key recovered by the longer search");
                    break;
                }
            }
        }
    }

    report.total = (int)scan.encrypted.size();

    if (!report.keyFound) {
        report.headline = L"no key could be recovered from what is on this machine";
        say(L"");
        say(L"[-] " + report.headline);
        report.advice.push_back(L"the private key lives in the RAM of the infected machine for about a second");
        report.advice.push_back(L"start the catcher before the sample: wannasmile.exe --grab --dump-out C:\\test\\key.bin");
        report.advice.push_back(L"then drop that key.bin onto this program together with the folder");
        if (sawModulus)
            report.advice.push_back(L"an image already held the modulus but not the primes, so it was taken too late");
        if (options.cleanAfter) {
            say(L"");
            runCleanup(roots.front(), true, log);
        }
        return report;
    }

    if (options.writeDky) {
        std::vector<unsigned char> blob;
        if (serializePrivateBlob(key, blob)) {
            fs::path dky;
            if (!scan.pky.empty()) {
                dky = scan.pky.front();
                dky.replace_extension(L".dky");
            } else {
                dky = report.outDir.parent_path() / L"00000000.dky";
            }
            std::ofstream out;
            openWrite(out, dky);
            out.write((const char*)blob.data(), (std::streamsize)blob.size());
            out.close();
            say(L"[+] " + dky.wstring() + L" written for the original decryptor");
            checkDky(dky, key, scan.encrypted);
            if (options.dkyOnly) {
                report.headline = L"00000000.dky is ready, " + dky.wstring();
                report.advice.push_back(L"put it beside 00000000.pky and start the original decryptor");
                if (options.writeDky && !scan.pky.empty() && scan.pky.front().parent_path() == dky.parent_path())
                    report.advice.push_back(L"it is already in the right folder");
                say(L"");
                g_log = nullptr;
                return report;
            }
        } else {
            say(L"[!] the recovered key could not be turned into a key blob");
        }
    }

    say(L"");
    say(L"[*] step 4: decryption");
    for (const fs::path& file : scan.encrypted) {
        fs::path rel;
        std::error_code rec;
        for (const fs::path& root : roots) {
            rel = fs::relative(file, root, rec);
            if (!rec && rel.wstring().find(L"..") != 0)
                break;
        }
        if (rec)
            rel = file.filename();

        DecryptOutcome result = decryptFile(file, key, report.outDir, rel.parent_path(),
                                            options.force);
        std::wstring name = file.filename().wstring();
        if (result.ok) {
            report.decrypted++;
            report.bytes += result.bytes;
            std::wstring note = result.partial ? L"  (the container was truncated)" : L"";
            say(L"  OK    " + name + L"  ->  " + std::wstring(result.kind.begin(), result.kind.end()) +
                note);
        } else {
            say(L"  FAIL  " + name + L"  (" +
                std::wstring(result.reason.begin(), result.reason.end()) + L")");
        }
    }

    report.headline = L"restored " + std::to_wstring(report.decrypted) + L" of " +
                      std::to_wstring(report.total) + L" files";
    say(L"");
    say(L"[*] " + report.headline + L", " + sizeText(report.bytes) + L" in " +
        report.outDir.wstring());

    if (report.decrypted < report.total)
        report.advice.push_back(L"some containers did not open, look at the FAIL lines above");

    if (options.cleanAfter) {
        say(L"");
        say(L"[*] step 5: cleanup");
        runCleanup(roots.front(), true, log);
    }

    g_log = nullptr;
    return report;
}
