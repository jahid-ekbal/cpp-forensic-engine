#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "installer/installer_res.h"

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>

#include <filesystem>
#include <fstream>
#include <string>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kAppName[] = L"REGIX Core Forensic Engine";
constexpr wchar_t kPublisher[] = L"REGIX STUDIO";
constexpr wchar_t kVersion[] = L"7.0.0";
constexpr wchar_t kExeName[] = L"RegixScanner.exe";
constexpr wchar_t kUninstallKey[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\REGIXCoreEngine";
constexpr wchar_t kRepoUrl[] = L"https://github.com/jahid-ekbal/cpp-forensic-engine";

constexpr int IDC_BTN_INSTALL = 1001;
constexpr int IDC_BTN_CLOSE = 1002;
constexpr int IDC_CHK_DESKTOP = 1003;
constexpr int IDC_CHK_STARTMENU = 1004;
constexpr int IDC_CHK_LAUNCH = 1005;
constexpr int IDC_PROGRESS = 1006;
constexpr int IDC_STATUS = 1007;

HICON g_icon = nullptr;
HFONT g_fontTitle = nullptr;
HFONT g_fontBody = nullptr;
HFONT g_fontSmall = nullptr;
HBRUSH g_bgBrush = nullptr;
HBRUSH g_cardBrush = nullptr;

HWND g_chkDesktop = nullptr;
HWND g_chkStartMenu = nullptr;
HWND g_chkLaunch = nullptr;
HWND g_btnInstall = nullptr;
HWND g_progress = nullptr;
HWND g_status = nullptr;
bool g_uninstallMode = false;
bool g_done = false;

std::wstring GetDefaultInstallDir() {
    wchar_t pf[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, 0, pf))) {
        return std::wstring(pf) + L"\\REGIX Studio\\REGIX Core";
    }
    return L"C:\\Program Files\\REGIX Studio\\REGIX Core";
}

std::wstring GetSelfPath() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return std::wstring(buf);
}

bool GetEmbeddedPayload(const void*& outData, DWORD& outSize) {
    HMODULE mod = GetModuleHandleW(nullptr);
    HRSRC hRes = FindResourceW(mod, MAKEINTRESOURCEW(IDR_PAYLOAD_EXE), RT_RCDATA);
    if (!hRes) return false;
    HGLOBAL hMem = LoadResource(mod, hRes);
    if (!hMem) return false;
    outData = LockResource(hMem);
    outSize = SizeofResource(mod, hRes);
    return outData != nullptr && outSize > 0;
}

bool CreateShortcut(const std::wstring& lnkPath, const std::wstring& targetExe, const std::wstring& workDir, const std::wstring& desc) {
    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&psl))) || !psl) {
        return false;
    }
    psl->SetPath(targetExe.c_str());
    psl->SetWorkingDirectory(workDir.c_str());
    psl->SetDescription(desc.c_str());
    psl->SetIconLocation(targetExe.c_str(), 0);

    IPersistFile* ppf = nullptr;
    bool ok = false;
    if (SUCCEEDED(psl->QueryInterface(IID_PPV_ARGS(&ppf))) && ppf) {
        std::error_code ec;
        fs::create_directories(fs::path(lnkPath).parent_path(), ec);
        ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return ok;
}

std::wstring GetDesktopShortcutPath() {
    wchar_t desk[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_DESKTOPDIRECTORY, nullptr, 0, desk))) {
        return std::wstring(desk) + L"\\REGIX Core.lnk";
    }
    return {};
}

std::wstring GetStartMenuShortcutPath() {
    wchar_t programs[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, programs))) {
        return std::wstring(programs) + L"\\REGIX Studio\\REGIX Core.lnk";
    }
    return {};
}

void RegisterUninstallEntry(const std::wstring& installDir, DWORD payloadSizeBytes) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kUninstallKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return;
    }
    const std::wstring exePath = installDir + L"\\" + kExeName;
    const std::wstring uninstPath = L"\"" + installDir + L"\\Uninstall.exe\" --uninstall";
    const DWORD sizeKb = payloadSizeBytes / 1024;
    const DWORD one = 1;

    auto setSz = [&](const wchar_t* name, const std::wstring& val) {
        RegSetValueExW(hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(val.c_str()),
                       static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
    };
    setSz(L"DisplayName", kAppName);
    setSz(L"DisplayVersion", kVersion);
    setSz(L"Publisher", kPublisher);
    setSz(L"DisplayIcon", exePath + L",0");
    setSz(L"InstallLocation", installDir);
    setSz(L"UninstallString", uninstPath);
    setSz(L"QuietUninstallString", uninstPath + L" --silent");
    setSz(L"URLInfoAbout", kRepoUrl);
    RegSetValueExW(hKey, L"EstimatedSize", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&sizeKb), sizeof(sizeKb));
    RegSetValueExW(hKey, L"NoModify", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
    RegSetValueExW(hKey, L"NoRepair", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
    RegCloseKey(hKey);
}

void SetUiStatus(const wchar_t* text, int pct) {
    if (g_status) SetWindowTextW(g_status, text);
    if (g_progress) SendMessageW(g_progress, PBM_SETPOS, pct, 0);
}

bool PerformInstall(const std::wstring& installDir, bool desktopShortcut, bool startMenuShortcut, bool launchAfter, std::wstring& outErr) {
    const void* data = nullptr;
    DWORD size = 0;
    SetUiStatus(L"Verifying embedded payload...", 15);
    if (!GetEmbeddedPayload(data, size)) {
        outErr = L"Embedded REGIX payload resource is missing or corrupted.";
        return false;
    }

    SetUiStatus(L"Creating installation directory...", 30);
    std::error_code ec;
    fs::create_directories(fs::path(installDir), ec);
    if (ec) {
        outErr = L"Failed to create directory: " + installDir;
        return false;
    }

    const std::wstring targetExe = installDir + L"\\" + kExeName;
    SetUiStatus(L"Extracting RegixScanner.exe...", 55);
    {
        std::ofstream out(targetExe, std::ios::binary | std::ios::trunc);
        if (!out) {
            outErr = L"Failed to write " + targetExe + L" (close the app if it is running).";
            return false;
        }
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
        if (!out) {
            outErr = L"Disk write failed while extracting RegixScanner.exe.";
            return false;
        }
    }

    // Copy installer as Uninstall.exe inside install folder
    SetUiStatus(L"Installing uninstaller...", 72);
    const std::wstring self = GetSelfPath();
    const std::wstring uninstExe = installDir + L"\\Uninstall.exe";
    if (_wcsicmp(self.c_str(), uninstExe.c_str()) != 0) {
        CopyFileW(self.c_str(), uninstExe.c_str(), FALSE);
    }

    SetUiStatus(L"Registering shortcuts & Windows Apps entry...", 88);
    if (desktopShortcut) {
        const auto lnk = GetDesktopShortcutPath();
        if (!lnk.empty()) CreateShortcut(lnk, targetExe, installDir, kAppName);
    }
    if (startMenuShortcut) {
        const auto lnk = GetStartMenuShortcutPath();
        if (!lnk.empty()) CreateShortcut(lnk, targetExe, installDir, kAppName);
    }
    RegisterUninstallEntry(installDir, size);

    SetUiStatus(L"Installation complete! Zero extra dependencies required.", 100);
    if (launchAfter) {
        ShellExecuteW(nullptr, L"open", targetExe.c_str(), nullptr, installDir.c_str(), SW_SHOWNORMAL);
    }
    return true;
}

bool PerformUninstall(const std::wstring& installDir) {
    SetUiStatus(L"Removing shortcuts...", 30);
    const auto desk = GetDesktopShortcutPath();
    if (!desk.empty()) DeleteFileW(desk.c_str());
    const auto sm = GetStartMenuShortcutPath();
    if (!sm.empty()) {
        DeleteFileW(sm.c_str());
        std::error_code ec;
        fs::remove(fs::path(sm).parent_path(), ec);
    }

    SetUiStatus(L"Removing Windows registry entry...", 60);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, kUninstallKey, KEY_WOW64_64KEY, 0);

    SetUiStatus(L"Removing application files...", 85);
    std::error_code ec;
    fs::remove(fs::path(installDir) / kExeName, ec);

    // Schedule self-deletion of Uninstall.exe & install directory cleanly after exit
    const std::wstring cmd = L"/c ping 127.0.0.1 -n 2 >nul & del /f /q \"" + installDir +
                             L"\\Uninstall.exe\" & rmdir \"" + installDir + L"\"";
    ShellExecuteW(nullptr, L"open", L"cmd.exe", cmd.c_str(), nullptr, SW_HIDE);

    SetUiStatus(L"REGIX Core has been uninstalled.", 100);
    return true;
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            g_bgBrush = CreateSolidBrush(RGB(13, 17, 24));
            g_cardBrush = CreateSolidBrush(RGB(22, 28, 39));
            g_fontTitle = CreateFontW(22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_fontBody = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_fontSmall = CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

            HWND hIcon = CreateWindowW(L"STATIC", nullptr, WS_CHILD | WS_VISIBLE | SS_ICON, 24, 22, 48, 48, hwnd, nullptr, nullptr, nullptr);
            if (g_icon) SendMessageW(hIcon, STM_SETICON, reinterpret_cast<WPARAM>(g_icon), 0);

            HWND hTitle = CreateWindowW(L"STATIC", g_uninstallMode ? L"Uninstall REGIX Core" : L"REGIX Core Setup",
                                        WS_CHILD | WS_VISIBLE, 86, 20, 380, 28, hwnd, nullptr, nullptr, nullptr);
            SendMessageW(hTitle, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontTitle), TRUE);

            const std::wstring subText = g_uninstallMode
                                             ? L"Remove REGIX Core v7.0, shortcuts, and registry entry."
                                             : L"Version 7.0.0  |  Standalone x64 Installer  |  Zero Dependencies";
            HWND hSub = CreateWindowW(L"STATIC", subText.c_str(), WS_CHILD | WS_VISIBLE, 86, 50, 390, 20, hwnd, nullptr, nullptr, nullptr);
            SendMessageW(hSub, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontSmall), TRUE);

            const std::wstring pathText = L"Location: " + GetDefaultInstallDir();
            HWND hPath = CreateWindowW(L"STATIC", pathText.c_str(), WS_CHILD | WS_VISIBLE, 26, 94, 448, 22, hwnd, nullptr, nullptr, nullptr);
            SendMessageW(hPath, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontSmall), TRUE);

            if (!g_uninstallMode) {
                auto addCheck = [&](int id, const wchar_t* text, int y) -> HWND {
                    HWND chk = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                             26, y + 2, 18, 18, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
                    HWND lbl = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE,
                                             50, y, 280, 22, hwnd, nullptr, nullptr, nullptr);
                    SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontBody), TRUE);
                    SendMessageW(chk, BM_SETCHECK, BST_CHECKED, 0);
                    return chk;
                };
                g_chkDesktop = addCheck(IDC_CHK_DESKTOP, L"Create Desktop shortcut", 126);
                g_chkStartMenu = addCheck(IDC_CHK_STARTMENU, L"Create Start Menu shortcut", 152);
                g_chkLaunch = addCheck(IDC_CHK_LAUNCH, L"Launch REGIX Core after install", 178);
            }

            g_status = CreateWindowW(L"STATIC", g_uninstallMode ? L"Ready to uninstall." : L"Ready to install.",
                                     WS_CHILD | WS_VISIBLE, 26, 212, 448, 20, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_STATUS)), nullptr, nullptr);
            SendMessageW(g_status, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontSmall), TRUE);

            g_progress = CreateWindowW(PROGRESS_CLASSW, nullptr, WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
                                       26, 236, 448, 12, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROGRESS)), nullptr, nullptr);
            SendMessageW(g_progress, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

            g_btnInstall = CreateWindowW(L"BUTTON", g_uninstallMode ? L"Uninstall" : L"Install Now",
                                         WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                         264, 264, 114, 34, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_INSTALL)), nullptr, nullptr);
            SendMessageW(g_btnInstall, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontBody), TRUE);

            HWND hClose = CreateWindowW(L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                        386, 264, 88, 34, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_CLOSE)), nullptr, nullptr);
            SendMessageW(hClose, WM_SETFONT, reinterpret_cast<WPARAM>(g_fontBody), TRUE);
            return 0;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, RGB(230, 237, 247));
            SetBkMode(hdc, TRANSPARENT);
            return reinterpret_cast<LRESULT>(g_bgBrush);
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, g_bgBrush);
            return 1;
        }
        case WM_COMMAND: {
            const int id = LOWORD(wp);
            if (id == IDC_BTN_CLOSE) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_BTN_INSTALL) {
                if (g_done) {
                    DestroyWindow(hwnd);
                    return 0;
                }
                EnableWindow(g_btnInstall, FALSE);
                if (g_uninstallMode) {
                    PerformUninstall(GetDefaultInstallDir());
                    SetWindowTextW(g_btnInstall, L"Done");
                    EnableWindow(g_btnInstall, TRUE);
                    g_done = true;
                } else {
                    const bool desk = SendMessageW(g_chkDesktop, BM_GETCHECK, 0, 0) == BST_CHECKED;
                    const bool sm = SendMessageW(g_chkStartMenu, BM_GETCHECK, 0, 0) == BST_CHECKED;
                    const bool launch = SendMessageW(g_chkLaunch, BM_GETCHECK, 0, 0) == BST_CHECKED;
                    std::wstring err;
                    if (PerformInstall(GetDefaultInstallDir(), desk, sm, launch, err)) {
                        SetWindowTextW(g_btnInstall, L"Finish");
                        EnableWindow(g_btnInstall, TRUE);
                        g_done = true;
                    } else {
                        SetUiStatus(L"Installation failed.", 0);
                        MessageBoxW(hwnd, err.c_str(), kAppName, MB_ICONERROR | MB_OK);
                        EnableWindow(g_btnInstall, TRUE);
                    }
                }
                return 0;
            }
            break;
        }
        case WM_DESTROY:
            if (g_bgBrush) DeleteObject(g_bgBrush);
            if (g_cardBrush) DeleteObject(g_cardBrush);
            if (g_fontTitle) DeleteObject(g_fontTitle);
            if (g_fontBody) DeleteObject(g_fontBody);
            if (g_fontSmall) DeleteObject(g_fontSmall);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    (void)CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    InitCommonControls();

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool silent = false;
    bool verifyOnly = false;
    std::wstring customDir;

    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--silent" || a == L"/S" || a == L"/s") silent = true;
        else if (a == L"--uninstall" || a == L"/U" || a == L"/u") g_uninstallMode = true;
        else if (a == L"--verify") verifyOnly = true;
        else if (a == L"--dir" && i + 1 < argc) customDir = argv[++i];
    }
    if (argv) LocalFree(argv);

    if (verifyOnly) {
        const void* data = nullptr;
        DWORD size = 0;
        const bool ok = GetEmbeddedPayload(data, size);
        CoUninitialize();
        return ok ? 0 : 2;
    }

    const std::wstring installDir = customDir.empty() ? GetDefaultInstallDir() : customDir;
    if (silent) {
        bool ok = false;
        if (g_uninstallMode) {
            ok = PerformUninstall(installDir);
        } else {
            std::wstring err;
            ok = PerformInstall(installDir, true, true, false, err);
        }
        CoUninitialize();
        return ok ? 0 : 1;
    }

    g_icon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_INSTALLER_ICON));
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = g_icon;
    wc.hIconSm = g_icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"REGIX_INSTALLER_WND";
    RegisterClassExW(&wc);

    RECT rc{ 0, 0, 500, 316 };
    AdjustWindowRect(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    const int winW = rc.right - rc.left;
    const int winH = rc.bottom - rc.top;
    const int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
    const int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

    HWND hwnd = CreateWindowW(
        wc.lpszClassName,
        g_uninstallMode ? L"Uninstall REGIX Core" : L"REGIX Core v7.0 Setup",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        posX, posY, winW, winH, nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) {
        CoUninitialize();
        return 1;
    }
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CoUninitialize();
    return 0;
}
