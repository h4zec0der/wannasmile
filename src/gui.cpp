#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>

#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "gui.h"
#include "smart.h"

namespace fs = std::filesystem;

#define WM_APP_LOG (WM_APP + 1)
#define WM_APP_DONE (WM_APP + 2)

static const int ID_LIST = 1001;
static const int ID_LOG = 1002;
static const int ID_ADDFOLDER = 1003;
static const int ID_ADDFILE = 1004;
static const int ID_START = 1005;
static const int ID_OPEN = 1006;
static const int ID_CLEAN = 1007;

static HWND g_window;
static HWND g_list;
static HWND g_log;
static HWND g_start;
static HWND g_open;
static HWND g_clean;
static HFONT g_font;
static std::vector<fs::path> g_targets;
static bool g_running = false;
static std::wstring g_outDir;

static void appendLog(const std::wstring& text)
{
    int length = GetWindowTextLengthW(g_log);
    std::wstring full;
    if (length > 0) {
        full.resize((size_t)length + 1, L'\0');
        GetWindowTextW(g_log, &full[0], length + 1);
        full.resize((size_t)length);
        full += L"\r\n";
    }
    full += text;
    SetWindowTextW(g_log, full.c_str());
    SendMessageW(g_log, EM_SETSEL, (WPARAM)full.size(), (LPARAM)full.size());
    SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
}

static void refreshList()
{
    SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
    for (const fs::path& item : g_targets)
        SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)item.wstring().c_str());
}

static void addTarget(const fs::path& path)
{
    for (const fs::path& item : g_targets)
        if (item == path)
            return;
    g_targets.push_back(path);
    refreshList();
}

static void addDropped(HDROP drop)
{
    UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    for (UINT i = 0; i < count; i++) {
        UINT length = DragQueryFileW(drop, i, nullptr, 0);
        std::wstring text(length, L'\0');
        DragQueryFileW(drop, i, &text[0], length + 1);
        addTarget(fs::path(text));
    }
}

static void pickFolder()
{
    BROWSEINFOW info = {};
    wchar_t name[MAX_PATH] = { 0 };
    info.hwndOwner = g_window;
    info.pszDisplayName = name;
    info.lpszTitle = L"Папка с зашифрованными файлами";
    info.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    LPITEMIDLIST id = SHBrowseForFolderW(&info);
    if (!id)
        return;
    if (SHGetPathFromIDListW(id, name))
        addTarget(fs::path(name));
    CoTaskMemFree(id);
}

static void pickFile()
{
    OPENFILENAMEW ofn = {};
    wchar_t name[MAX_PATH * 4] = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_window;
    ofn.lpstrFilter = L"Все файлы\0*.*\0Дампы и образы\0*.dmp;*.raw;*.vmem;*.bin;*.img;*.mem\0";
    ofn.lpstrFile = name;
    ofn.nMaxFile = sizeof(name) / sizeof(name[0]);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn))
        return;

    const wchar_t* cursor = name;
    std::wstring first(cursor);
    cursor += first.size() + 1;
    if (*cursor == L'\0') {
        addTarget(fs::path(first));
        return;
    }
    fs::path folder(first);
    while (*cursor) {
        std::wstring leaf(cursor);
        cursor += leaf.size() + 1;
        addTarget(folder / leaf);
    }
}

static void startWork()
{
    if (g_running)
        return;
    if (g_targets.empty()) {
        appendLog(L"Сначала перетащи папку или файл памяти в окно.");
        return;
    }

    g_running = true;
    EnableWindow(g_start, FALSE);
    EnableWindow(g_open, FALSE);
    SetWindowTextW(g_log, L"");

    bool cleanAfter = SendMessageW(g_clean, BM_GETCHECK, 0, 0) == BST_CHECKED;
    std::vector<fs::path> targets = g_targets;

    appendLog(L"Начал. Методы пойдут подряд, ничего настраивать не нужно.");
    std::thread worker([targets, cleanAfter]() {
        SmartOptions options;
        options.cleanAfter = cleanAfter;
        options.budgetSeconds = 1200;
        SmartReport report = runSmart(targets, options,
                                      [](const std::wstring& text) {
                                          PostMessageW(g_window, WM_APP_LOG, 0,
                                                       (LPARAM)new std::wstring(text));
                                      });

        std::wstring tail = report.headline;
        if (!report.advice.empty()) {
            tail += L"\r\n";
            for (const std::wstring& note : report.advice)
                tail += L"  " + note + L"\r\n";
        }
        if (!report.outDir.empty())
            g_outDir = report.outDir.wstring();
        PostMessageW(g_window, WM_APP_DONE, report.keyFound ? 1 : 0,
                     (LPARAM)new std::wstring(tail));
    });
    worker.detach();
}

static void layout(HWND window)
{
    RECT area;
    GetClientRect(window, &area);
    int width = area.right - area.left;
    int height = area.bottom - area.top;
    int top = 40;
    int bottom = height - 44;

    MoveWindow(g_list, 12, top, 250, bottom - top - 12, TRUE);
    MoveWindow(g_log, 274, top, width - 286, bottom - top - 12, TRUE);
    MoveWindow(g_open, 12, bottom, 170, 26, TRUE);
    MoveWindow(g_start, width - 190, bottom, 178, 26, TRUE);
}

static LRESULT CALLBACK windowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message) {
    case WM_CREATE: {
        g_window = window;
        g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

        CreateWindowW(L"BUTTON", L"Добавить папку", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12, 10,
                      150, 26, window, (HMENU)ID_ADDFOLDER, nullptr, nullptr);
        CreateWindowW(L"BUTTON", L"Добавить файл", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 170, 10,
                      150, 26, window, (HMENU)ID_ADDFILE, nullptr, nullptr);
        g_clean = CreateWindowW(L"BUTTON", L"Удалить малварь после расшифровки",
                                WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 330, 14, 300, 22, window,
                                (HMENU)ID_CLEAN, nullptr, nullptr);
        g_start = CreateWindowW(L"BUTTON", L"Начать", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                0, 0, 0, 0, window, (HMENU)ID_START, nullptr, nullptr);

        g_list = CreateWindowW(L"LISTBOX",
                               L"",
                               WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_BORDER | LBS_NOINTEGRALHEIGHT,
                               12, 40, 250, 400, window, (HMENU)ID_LIST, nullptr, nullptr);

        g_log = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_BORDER |
                                              ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                              274, 40, 500, 400, window, (HMENU)ID_LOG, nullptr, nullptr);

        g_open = CreateWindowW(L"BUTTON", L"Открыть результат", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0,
                               window, (HMENU)ID_OPEN, nullptr, nullptr);
        EnableWindow(g_open, FALSE);

        SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_log, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_clean, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_start, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_open, WM_SETFONT, (WPARAM)g_font, TRUE);
        refreshList();

        DragAcceptFiles(window, TRUE);
        appendLog(L"Перетащи сюда папку с зашифрованными файлами.");
        appendLog(L"Можно добавить дамп, образ памяти или отдельный .WNCRY, программа поймёт.");
        appendLog(L"Потом нажми Начать, дальше она всё переберёт сама.");
        return 0;
    }
    case WM_SIZE:
        layout(window);
        return 0;
    case WM_DROPFILES:
        addDropped((HDROP)wParam);
        DragFinish((HDROP)wParam);
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == ID_ADDFOLDER)
            pickFolder();
        else if (id == ID_ADDFILE)
            pickFile();
        else if (id == ID_START)
            startWork();
        else if (id == ID_OPEN) {
            if (!g_outDir.empty())
                ShellExecuteW(nullptr, L"open", g_outDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
        return 0;
    }
    case WM_APP_LOG: {
        std::unique_ptr<std::wstring> text((std::wstring*)lParam);
        if (text)
            appendLog(*text);
        return 0;
    }
    case WM_APP_DONE: {
        std::unique_ptr<std::wstring> text((std::wstring*)lParam);
        if (text && !text->empty())
            appendLog(*text);
        g_running = false;
        EnableWindow(g_start, TRUE);
        EnableWindow(g_open, wParam ? TRUE : FALSE);
        if (wParam)
            appendLog(L"Готово. Можно открыть папку с результатом.");
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

int runGui(HINSTANCE instance, const std::vector<fs::path>& initial)
{
    for (const fs::path& item : initial)
        g_targets.push_back(item);

    WNDCLASSW cls = {};
    cls.lpfnWndProc = windowProc;
    cls.hInstance = instance;
    cls.lpszClassName = L"wannasmileWindow";
    cls.hCursor = LoadCursor(nullptr, IDC_ARROW);
    cls.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&cls);

    HWND window = CreateWindowExW(WS_EX_ACCEPTFILES, L"wannasmileWindow",
                                  L"wannasmile: восстановление файлов",
                                  WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                                  900, 620, nullptr, nullptr, instance, nullptr);
    if (!window)
        return 1;

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return 0;
}
