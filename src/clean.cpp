#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

#include "clean.h"

namespace fs = std::filesystem;

static std::function<void(const std::wstring&)> g_logger;

static void emitLog(const std::wstring& text)
{
    if (g_logger)
        g_logger(text);
}

static std::wstring lower(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

static const std::vector<std::wstring> kProcessNames = {
    L"@wanadecryptor@.exe", L"tasksche.exe",
    L"taskdl.exe", L"taskse.exe", L"wcry.exe", L"mssecsvc.exe"
};

static const std::vector<std::wstring> kFileNames = {
    L"@wanadecryptor@.exe", L"@wanadecryptor@.exe.lnk",
    L"@wanadecryptor@.bmp", L"@please_read_me@.txt",
    L"tasksche.exe", L"taskdl.exe", L"taskse.exe", L"taskhsvc.exe",
    L"tor.exe", L"wcry.exe", L"mssecsvc.exe", L"00000000.res", L"qeriuwjhrf"
};

static const std::vector<std::wstring> kRunMarkers = {
    L"tasksche", L"taskse", L"taskdl", L"mssecsvc", L"wanacry", L"wcry",
    L"@wana", L"taskhsvc"
};

static std::wstring lowerName(std::wstring s)
{
    for (wchar_t& c : s)
        c = (wchar_t)towlower(c);
    return s;
}

static bool sameName(const std::wstring& a, const std::wstring& b)
{
    return lowerName(a) == lowerName(b);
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
                emitLog(L"  process   " + full + L" (pid " + std::to_wstring(ids[i]) + L")\n");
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
        emitLog(std::wstring(L"  service   ") + name + L"\n");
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
                emitLog(std::wstring(L"  registry  ") + sub + L"\n");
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
                        emitLog(L"  registry  " + std::wstring(sub) + L"\\" + name + L"\n");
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
            emitLog(L"  file      " + path.wstring() + L"\n");
            files.push_back(path);
        }
    }

    for (const fs::path& d : dirs)
        emitLog(L"  folder    " + d.wstring() + L"\n");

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
            emitLog(L"  file      " + p.wstring() + L"\n");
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

int runCleanup(const std::filesystem::path& root, bool apply,
               const std::function<void(const std::wstring&)>& log)
{
    g_logger = log;
    emitLog(apply ? L"\nRemoving malware artifacts:" : L"\nMalware artifacts that would be removed:");
    int processes = killProcesses(apply);
    int services = cleanServices(apply);
    int registry = cleanRegistry(apply);
    int files = cleanFiles(root, apply);
    if (apply)
        restoreWallpaper();

    emitLog(L"");
    emitLog(std::wstring(apply ? L"Removed: " : L"Found: ") +
         std::to_wstring(processes) + L" process(es), " +
         std::to_wstring(services) + L" service(s), " +
         std::to_wstring(registry) + L" registry entry(ies), " +
         std::to_wstring(files) + L" file(s)");
    if (apply)
        emitLog(L"Desktop wallpaper reset. Reboot is recommended after cleanup.");
    g_logger = nullptr;
    return processes + services + registry + files;
}

