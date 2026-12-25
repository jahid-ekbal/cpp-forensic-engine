#include "app/cli/cli_runner.hpp"
#include "core/common/string_util.hpp"
#include "core/engine.hpp"
#include "core/export/exporter.hpp"

#include <windows.h>

#include <cstdio>
#include <iostream>
#include <string>

namespace regix::cli {

int RunCli(int argc, wchar_t** argv) {
    // Attach to parent console when invoked from terminal in WIN32 subsystem binary
    if (AttachConsole(ATTACH_PARENT_PROCESS) || AllocConsole()) {
        FILE* fOut = nullptr;
        FILE* fErr = nullptr;
        freopen_s(&fOut, "CONOUT$", "w", stdout);
        freopen_s(&fErr, "CONOUT$", "w", stderr);
    }
    SetConsoleOutputCP(CP_UTF8);

    ScanConfig cfg;
    cfg.applyProfile(ScanProfile::Full);

    std::wstring htmlOut;
    std::wstring jsonOut;
    std::wstring csvOut;

    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--cli") continue;
        if (arg == L"--quick") cfg.applyProfile(ScanProfile::Quick);
        else if (arg == L"--full") cfg.applyProfile(ScanProfile::Full);
        else if (arg == L"--mask-user") cfg.maskUsernameInExport = true;
        else if (arg == L"--browser-history") cfg.enableBrowserHistory = true;
        else if (arg == L"--adb") cfg.enableAdbEmulatorCheck = true;
        else if (arg == L"--html" && i + 1 < argc) htmlOut = argv[++i];
        else if (arg == L"--json" && i + 1 < argc) jsonOut = argv[++i];
        else if (arg == L"--csv" && i + 1 < argc) csvOut = argv[++i];
        else if (arg == L"--rules" && i + 1 < argc) cfg.customRulesPath = str::WideToUtf8(argv[++i]);
        else if (arg == L"--help" || arg == L"-h") {
            std::cout << "REGIX Core Forensic Engine v7.0 CLI\n"
                      << "Usage: RegixScanner.exe --cli [options]\n"
                      << "  --quick             Run quick forensic scan\n"
                      << "  --full              Run full forensic scan (default)\n"
                      << "  --browser-history   Include opt-in Chromium history scan\n"
                      << "  --adb               Include opt-in ADB emulator check\n"
                      << "  --mask-user         Mask Windows username in exported reports\n"
                      << "  --rules <file>      Load custom JSON or YARA-like rules\n"
                      << "  --html <file>       Export interactive HTML report\n"
                      << "  --json <file>       Export JSON report\n"
                      << "  --csv  <file>       Export CSV report\n";
            return 0;
        }
    }

    // Optional session-only VT key from environment variable REGIX_VT_API_KEY
    wchar_t keyEnv[256]{};
    const DWORD klen = GetEnvironmentVariableW(L"REGIX_VT_API_KEY", keyEnv, static_cast<DWORD>(std::size(keyEnv)));
    if (klen > 0 && klen < std::size(keyEnv)) {
        cfg.vtApiKey.assign(str::WideToUtf8(std::wstring_view(keyEnv, klen)));
        SecureZeroMemory(keyEnv, sizeof(keyEnv));
    }

    std::cout << "=================================================================\n"
              << " REGIX CORE FORENSIC & ANTI-CHEAT ENGINE v7.0 (HEADLESS CLI)\n"
              << "=================================================================\n";

    ScanCallbacks cb;
    cb.onLog = [](LogLevel lvl, const std::string& msg) {
        std::cout << "[" << ToString(lvl) << "] " << msg << "\n";
    };
    cb.onFinding = [](const Finding& f) {
        if (f.severity >= Severity::Medium) {
            std::cout << "  -> [" << ToString(f.bucket) << "][" << ToString(f.severity) << "] " << f.title << "\n";
        }
    };

    ForensicEngine engine;
    const ScanReport report = engine.run(cfg, cb);
    cfg.vtApiKey.clear();

    std::cout << "\n-----------------------------------------------------------------\n"
              << report.summary.narrative << "\n"
              << "Checked: " << report.summary.totalItemsChecked
              << " | Skipped: " << report.summary.totalSkipped
              << " | Access Denied: " << report.summary.totalAccessDenied
              << " | Duration: " << str::FormatDurationMs(report.summary.totalDurationMs) << "\n"
              << "-----------------------------------------------------------------\n";

    std::string err;
    if (!htmlOut.empty()) {
        if (exporter::ExportHtml(report, htmlOut, cfg.maskUsernameInExport, &err))
            std::cout << "[EXPORT] HTML written to " << str::WideToUtf8(htmlOut) << "\n";
        else
            std::cerr << "[ERROR] HTML export failed: " << err << "\n";
    }
    if (!jsonOut.empty()) {
        if (exporter::ExportJson(report, jsonOut, cfg.maskUsernameInExport, &err))
            std::cout << "[EXPORT] JSON written to " << str::WideToUtf8(jsonOut) << "\n";
        else
            std::cerr << "[ERROR] JSON export failed: " << err << "\n";
    }
    if (!csvOut.empty()) {
        if (exporter::ExportCsv(report, csvOut, cfg.maskUsernameInExport, &err))
            std::cout << "[EXPORT] CSV written to " << str::WideToUtf8(csvOut) << "\n";
        else
            std::cerr << "[ERROR] CSV export failed: " << err << "\n";
    }

    return report.summary.verdict == Verdict::Cheating ? 2 : (report.summary.verdict == Verdict::Suspicious ? 1 : 0);
}

} // namespace regix::cli
