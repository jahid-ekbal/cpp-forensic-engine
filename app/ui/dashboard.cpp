#include "app/ui/dashboard.hpp"
#include "core/common/string_util.hpp"
#include "core/engine.hpp"
#include "core/export/exporter.hpp"
#include "core/scanners/scanners.hpp"

#include <commdlg.h>
#include <shellapi.h>
#include <imgui.h>

#include <algorithm>
#include <cstring>

namespace regix::ui {

namespace {

ImVec4 ColorForSeverity(Severity s) {
    switch (s) {
        case Severity::Critical: return ImVec4(1.00f, 0.30f, 0.43f, 1.0f);
        case Severity::High:     return ImVec4(1.00f, 0.55f, 0.26f, 1.0f);
        case Severity::Medium:   return ImVec4(1.00f, 0.82f, 0.40f, 1.0f);
        case Severity::Low:      return ImVec4(0.31f, 0.66f, 0.87f, 1.0f);
        case Severity::Info:     return ImVec4(0.55f, 0.60f, 0.68f, 1.0f);
    }
    return ImVec4(0.7f, 0.7f, 0.7f, 1.0f);
}

ImVec4 ColorForVerdict(Verdict v) {
    switch (v) {
        case Verdict::Cheating:   return ImVec4(1.00f, 0.30f, 0.43f, 1.0f);
        case Verdict::Suspicious: return ImVec4(1.00f, 0.82f, 0.40f, 1.0f);
        case Verdict::Legit:      return ImVec4(0.18f, 0.77f, 0.71f, 1.0f);
    }
    return ImVec4(0.7f, 0.7f, 0.7f, 1.0f);
}

ImVec4 ColorForModuleStatus(ModuleStatus st) {
    switch (st) {
        case ModuleStatus::Ok:           return ImVec4(0.18f, 0.77f, 0.71f, 1.0f);
        case ModuleStatus::Skipped:      return ImVec4(0.55f, 0.60f, 0.68f, 1.0f);
        case ModuleStatus::AccessDenied: return ImVec4(1.00f, 0.55f, 0.26f, 1.0f);
        case ModuleStatus::Cancelled:    return ImVec4(1.00f, 0.82f, 0.40f, 1.0f);
        case ModuleStatus::Unavailable:
        case ModuleStatus::Error:        return ImVec4(1.00f, 0.30f, 0.43f, 1.0f);
    }
    return ImVec4(0.7f, 0.7f, 0.7f, 1.0f);
}

std::wstring PromptSaveDialog(const wchar_t* filter, const wchar_t* defaultExt, const wchar_t* defaultName) {
    wchar_t fileBuf[MAX_PATH]{};
    wcsncpy_s(fileBuf, defaultName, _TRUNCATE);
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = defaultExt;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (GetSaveFileNameW(&ofn)) {
        return std::wstring(fileBuf);
    }
    return {};
}

std::wstring PromptOpenRulesDialog() {
    wchar_t fileBuf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = L"Rule Files (*.json;*.yar;*.yara)\0*.json;*.yar;*.yara\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        return std::wstring(fileBuf);
    }
    return {};
}

} // namespace

DashboardApp::DashboardApp() {
    config_.applyProfile(ScanProfile::Full);
    refreshProcesses();
}

DashboardApp::~DashboardApp() {
    stopScan();
    if (worker_.joinable()) {
        worker_.join();
    }
    // Session/RAM-only security guarantee: wipe API key buffer from memory on exit
    SecureZeroMemory(vtKeyInput_, sizeof(vtKeyInput_));
    config_.vtApiKey.clear();
}

void DashboardApp::selectTab(int index) {
    if (index >= 0 && index <= static_cast<int>(Tab::Logs)) {
        activeTab_ = static_cast<Tab>(index);
    }
}

void DashboardApp::loadReport(ScanReport report) {
    std::lock_guard<std::mutex> lock(dataMutex_);
    report_ = std::move(report);
    liveFindings_ = report_.findings;
    if (!report_.logs.empty()) liveLogs_ = report_.logs;
    currentModule_ = "Complete";
    currentStatus_ = report_.summary.wasCancelled ? "Scan Cancelled" : "Scan Complete";
    progress_.store(1.0f);
    selectedFinding_ = liveFindings_.empty() ? -1 : 0;
}

void DashboardApp::selectFinding(int index) {
    selectedFinding_ = index;
}

void DashboardApp::applyTheme() {
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.PopupRounding = 8.0f;
    style.ScrollbarRounding = 6.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.WindowPadding = ImVec2(14, 14);
    style.FramePadding = ImVec2(10, 6);
    style.ItemSpacing = ImVec2(10, 8);
    style.CellPadding = ImVec2(8, 6);
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.0f;
    style.FrameBorderSize = 1.0f;

    ImVec4* c = style.Colors;
    c[ImGuiCol_WindowBg]         = ImVec4(0.043f, 0.059f, 0.090f, 1.0f);
    c[ImGuiCol_ChildBg]          = ImVec4(0.071f, 0.094f, 0.149f, 1.0f);
    c[ImGuiCol_PopupBg]          = ImVec4(0.075f, 0.100f, 0.160f, 1.0f);
    c[ImGuiCol_Border]           = ImVec4(0.185f, 0.245f, 0.355f, 1.0f);
    c[ImGuiCol_FrameBg]          = ImVec4(0.090f, 0.125f, 0.195f, 1.0f);
    c[ImGuiCol_FrameBgHovered]   = ImVec4(0.130f, 0.180f, 0.275f, 1.0f);
    c[ImGuiCol_FrameBgActive]    = ImVec4(0.165f, 0.230f, 0.345f, 1.0f);
    c[ImGuiCol_Button]           = ImVec4(0.114f, 0.200f, 0.320f, 1.0f);
    c[ImGuiCol_ButtonHovered]    = ImVec4(0.165f, 0.300f, 0.470f, 1.0f);
    c[ImGuiCol_ButtonActive]     = ImVec4(0.220f, 0.450f, 0.720f, 1.0f);
    c[ImGuiCol_Header]           = ImVec4(0.110f, 0.210f, 0.330f, 0.9f);
    c[ImGuiCol_HeaderHovered]    = ImVec4(0.150f, 0.280f, 0.440f, 0.9f);
    c[ImGuiCol_HeaderActive]     = ImVec4(0.200f, 0.360f, 0.560f, 1.0f);
    c[ImGuiCol_TableHeaderBg]    = ImVec4(0.059f, 0.086f, 0.141f, 1.0f);
    c[ImGuiCol_TableBorderLight] = ImVec4(0.141f, 0.188f, 0.278f, 0.6f);
    c[ImGuiCol_TableRowBgAlt]    = ImVec4(0.085f, 0.112f, 0.172f, 0.5f);
    c[ImGuiCol_Text]             = ImVec4(0.902f, 0.929f, 0.969f, 1.0f);
    c[ImGuiCol_TextDisabled]     = ImVec4(0.560f, 0.630f, 0.745f, 1.0f);
    c[ImGuiCol_CheckMark]        = ImVec4(0.220f, 0.741f, 0.973f, 1.0f);
    c[ImGuiCol_PlotHistogram]    = ImVec4(0.220f, 0.741f, 0.973f, 1.0f);
    c[ImGuiCol_SliderGrab]       = ImVec4(0.220f, 0.741f, 0.973f, 1.0f);
}

void DashboardApp::refreshProcesses() {
    auto list = scanners::ListRunningProcesses();
    std::lock_guard<std::mutex> lock(dataMutex_);
    processes_ = std::move(list);
    selectedProcFlags_.assign(processes_.size(), 0);
}

void DashboardApp::startScan() {
    if (scanning_.load()) return;

    ScanConfig cfg = config_;
    cfg.customRulesPath = str::Trim(rulesPathInput_);
    const std::size_t keyLen = std::strlen(vtKeyInput_);
    if (keyLen > 0) {
        cfg.vtApiKey.assign(vtKeyInput_, keyLen);
    } else {
        cfg.vtApiKey.clear();
    }

    cfg.targetPids.clear();
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        for (std::size_t i = 0; i < processes_.size() && i < selectedProcFlags_.size(); ++i) {
            if (selectedProcFlags_[i]) cfg.targetPids.push_back(processes_[i].pid);
        }
        report_ = ScanReport{};
        liveFindings_.clear();
        liveLogs_.clear();
        currentModule_ = "Initializing";
        currentStatus_ = "Starting scan...";
        selectedFinding_ = -1;
    }

    cancelRequested_.store(false);
    progress_.store(0.0f);
    scanning_.store(true);

    worker_ = std::jthread([this, cfg = std::move(cfg)]() mutable {
        ScanCallbacks cb;
        cb.cancelToken = &cancelRequested_;
        cb.onProgress = [this](float p, const std::string& mod, const std::string& status) {
            progress_.store(p);
            std::lock_guard<std::mutex> lock(dataMutex_);
            currentModule_ = mod;
            currentStatus_ = status;
        };
        cb.onLog = [this](LogLevel lvl, const std::string& msg) {
            std::lock_guard<std::mutex> lock(dataMutex_);
            liveLogs_.push_back({ str::NowIso8601(), lvl, msg });
            if (liveLogs_.size() > 1000) {
                liveLogs_.erase(liveLogs_.begin());
            }
        };
        cb.onFinding = [this](const Finding& f) {
            std::lock_guard<std::mutex> lock(dataMutex_);
            liveFindings_.push_back(f);
        };

        ForensicEngine engine;
        ScanReport finalReport = engine.run(cfg, cb);
        cfg.vtApiKey.clear();

        {
            std::lock_guard<std::mutex> lock(dataMutex_);
            report_ = std::move(finalReport);
            liveFindings_ = report_.findings;
            currentModule_ = "Complete";
            currentStatus_ = report_.summary.wasCancelled ? "Scan Cancelled" : "Scan Complete";
        }
        progress_.store(1.0f);
        scanning_.store(false);
    });
}

void DashboardApp::stopScan() {
    if (scanning_.load()) {
        cancelRequested_.store(true);
        std::lock_guard<std::mutex> lock(dataMutex_);
        currentStatus_ = "Stopping after current step...";
    }
}

void DashboardApp::copyToClipboard(const std::string& text) {
    if (text.empty()) return;
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    const std::wstring w = str::Utf8ToWide(text);
    const SIZE_T bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* ptr = GlobalLock(mem);
        if (ptr) {
            std::memcpy(ptr, w.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        }
    }
    CloseClipboard();
    toastMessage_ = "Copied to clipboard";
    toastExpireTime_ = ImGui::GetTime() + 2.5;
}

void DashboardApp::openVirusTotal(const std::string& sha256) {
    if (sha256.empty()) return;
    const std::wstring url = L"https://www.virustotal.com/gui/file/" + str::Utf8ToWide(sha256);
    ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void DashboardApp::revealInExplorer(const std::string& utf8Path) {
    if (utf8Path.empty()) return;
    const std::wstring wpath = str::NormalizeWindowsPath(str::Utf8ToWide(utf8Path));
    const std::wstring param = L"/select,\"" + wpath + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
}

void DashboardApp::exportReport(int formatIndex) {
    ScanReport copy;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        if (report_.modules.empty()) {
            toastMessage_ = "Run a scan before exporting";
            toastExpireTime_ = ImGui::GetTime() + 2.5;
            return;
        }
        copy = report_;
    }

    std::wstring path;
    bool ok = false;
    std::string err;
    if (formatIndex == 0) {
        path = PromptSaveDialog(L"HTML Report (*.html)\0*.html\0", L"html", L"regix_report.html");
        if (!path.empty()) ok = exporter::ExportHtml(copy, path, config_.maskUsernameInExport, &err);
    } else if (formatIndex == 1) {
        path = PromptSaveDialog(L"JSON Report (*.json)\0*.json\0", L"json", L"regix_report.json");
        if (!path.empty()) ok = exporter::ExportJson(copy, path, config_.maskUsernameInExport, &err);
    } else if (formatIndex == 2) {
        path = PromptSaveDialog(L"CSV Report (*.csv)\0*.csv\0", L"csv", L"regix_report.csv");
        if (!path.empty()) ok = exporter::ExportCsv(copy, path, config_.maskUsernameInExport, &err);
    } else {
        path = PromptSaveDialog(L"Text Report (*.txt)\0*.txt\0", L"txt", L"regix_report.txt");
        if (!path.empty()) ok = exporter::ExportTxt(copy, path, config_.maskUsernameInExport, &err);
    }

    if (!path.empty()) {
        toastMessage_ = ok ? ("Exported: " + str::WideToUtf8(path)) : ("Export failed: " + err);
        toastExpireTime_ = ImGui::GetTime() + 3.5;
    }
}

void DashboardApp::renderSidebar() {
    ImGui::BeginChild("Sidebar", ImVec2(220, 0), ImGuiChildFlags_Border);
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.22f, 0.74f, 0.97f, 1.0f));
    ImGui::SetWindowFontScale(1.25f);
    ImGui::TextUnformatted("REGIX CORE");
    ImGui::SetWindowFontScale(1.0f);
    ImGui::PopStyleColor();
    ImGui::TextDisabled("Forensic Engine v7.0");
    ImGui::Separator();

    auto navBtn = [&](const char* label, Tab t) {
        const bool active = (activeTab_ == t);
        if (active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.16f, 0.36f, 0.56f, 1.0f));
        if (ImGui::Button(label, ImVec2(-1, 36))) activeTab_ = t;
        if (active) ImGui::PopStyleColor();
    };

    navBtn("  Dashboard", Tab::Overview);
    navBtn("  Findings", Tab::Findings);
    navBtn("  Run Timeline", Tab::Timeline);
    navBtn("  Modules", Tab::Modules);
    navBtn("  Process Picker", Tab::Processes);
    navBtn("  Settings & VT Key", Tab::Settings);
    navBtn("  Live Logs", Tab::Logs);

    ImGui::Dummy(ImVec2(0, 12));
    ImGui::Separator();
    ImGui::TextDisabled("Mode: Read-Only Safe");
    const bool hasKey = (std::strlen(vtKeyInput_) > 0);
    ImGui::TextColored(hasKey ? ImVec4(0.18f, 0.77f, 0.71f, 1.0f) : ImVec4(0.55f, 0.60f, 0.68f, 1.0f),
                       hasKey ? "VT Key: RAM Session" : "VT Key: Not Set");
    ImGui::TextColored(scanners::IsCurrentProcessAdmin() ? ImVec4(0.18f, 0.77f, 0.71f, 1.0f) : ImVec4(1.0f, 0.55f, 0.26f, 1.0f),
                       scanners::IsCurrentProcessAdmin() ? "Privilege: Admin" : "Privilege: Standard");
    ImGui::EndChild();
}

void DashboardApp::renderOverviewTab() {
    const bool isScanning = scanning_.load();
    float p = progress_.load();
    std::string modName, statusText;
    ScanSummary sum;
    bool hasReport = false;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        modName = currentModule_;
        statusText = currentStatus_;
        sum = report_.summary;
        hasReport = !report_.modules.empty();
    }

    const float spacingX = ImGui::GetStyle().ItemSpacing.x;

    // Action Bar (auto-height so buttons wrap cleanly on narrow windows without clipping)
    ImGui::BeginChild("TopBar", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    const float topAvail = ImGui::GetContentRegionAvail().x;
    const bool singleRow = (topAvail >= 820.0f);

    if (!isScanning) {
        if (ImGui::Button("Quick Scan", ImVec2(115, 34))) {
            config_.applyProfile(ScanProfile::Quick);
            startScan();
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.12f, 0.52f, 0.74f, 1.0f));
        if (ImGui::Button("Full Forensic Scan", ImVec2(155, 34))) {
            config_.applyProfile(ScanProfile::Full);
            startScan();
        }
        ImGui::PopStyleColor();
        ImGui::SameLine();
        if (ImGui::Button("Custom Profile", ImVec2(130, 34))) {
            config_.profile = ScanProfile::Custom;
            startScan();
        }
    } else {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.75f, 0.20f, 0.28f, 1.0f));
        if (ImGui::Button("Stop / Cancel Scan", ImVec2(180, 34))) {
            stopScan();
        }
        ImGui::PopStyleColor();
    }

    const float exportGroupW = 92.0f + 60.0f + 56.0f + 56.0f + spacingX * 3.0f;
    if (singleRow) {
        ImGui::SameLine(ImGui::GetContentRegionMax().x - exportGroupW);
    }
    if (ImGui::Button("Export HTML", ImVec2(92, 34))) exportReport(0);
    ImGui::SameLine();
    if (ImGui::Button("JSON", ImVec2(60, 34))) exportReport(1);
    ImGui::SameLine();
    if (ImGui::Button("CSV", ImVec2(56, 34))) exportReport(2);
    ImGui::SameLine();
    if (ImGui::Button("TXT", ImVec2(56, 34))) exportReport(3);

    const std::string barText = modName + "  |  " + statusText;
    ImGui::ProgressBar(p, ImVec2(-1, 22), barText.c_str());
    ImGui::EndChild();

    // Verdict & KPI cards (exact spacing math prevents right-edge clipping at any width)
    const float avail = ImGui::GetContentRegionAvail().x;
    const float cardW = (avail - spacingX * 3.0f) / 4.0f;

    auto kpiCard = [&](const char* id, const char* label, const std::string& val, ImVec4 col) {
        ImGui::BeginChild(id, ImVec2(cardW, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
        ImGui::TextDisabled("%s", label);
        ImGui::SetWindowFontScale(cardW < 180.0f ? 1.35f : 1.55f);
        ImGui::TextColored(col, "%s", val.c_str());
        ImGui::SetWindowFontScale(1.0f);
        ImGui::EndChild();
    };

    kpiCard("c1", "VERDICT", hasReport ? ToString(sum.verdict) : "READY",
            hasReport ? ColorForVerdict(sum.verdict) : ImVec4(0.55f, 0.60f, 0.68f, 1.0f));
    ImGui::SameLine();
    kpiCard("c2", "RISK SCORE", hasReport ? (std::to_string(sum.riskScore) + " / 100") : "--",
            sum.riskScore >= 50 ? ImVec4(1.0f, 0.30f, 0.43f, 1.0f) : ImVec4(0.22f, 0.74f, 0.97f, 1.0f));
    ImGui::SameLine();
    kpiCard("c3", "CLEANING SCORE", hasReport ? (std::to_string(sum.cleaningScore) + " / 100") : "--",
            sum.cleaningScore >= 40 ? ImVec4(1.0f, 0.55f, 0.26f, 1.0f) : ImVec4(0.18f, 0.77f, 0.71f, 1.0f));
    ImGui::SameLine();
    const std::uint64_t up = scanners::GetSystemUptimeSeconds();
    kpiCard("c4", "SYSTEM UPTIME", str::FormatUptime(up),
            up < 3600ULL ? ImVec4(1.0f, 0.82f, 0.40f, 1.0f) : ImVec4(0.90f, 0.93f, 0.97f, 1.0f));

    // Bucket counts row
    ImGui::BeginChild("Buckets", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    if (ImGui::BeginTable("BucketGrid", 5, ImGuiTableFlags_SizingStretchSame)) {
        auto bCell = [](const char* name, int n, ImVec4 col) {
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", name);
            ImGui::TextColored(col, "%d", n);
        };
        ImGui::TableNextRow();
        bCell("DETECTS", sum.detectsCount, ImVec4(1.00f, 0.30f, 0.43f, 1.0f));
        bCell("ANTI-FORENSICS", sum.antiForensicsCount, ImVec4(1.00f, 0.55f, 0.26f, 1.0f));
        bCell("SUSPICIOUS", sum.suspiciousCount, ImVec4(1.00f, 0.82f, 0.40f, 1.0f));
        bCell("WARNINGS", sum.warningsCount, ImVec4(0.31f, 0.66f, 0.87f, 1.0f));
        bCell("INTEGRITY", sum.integrityCount, ImVec4(0.55f, 0.60f, 0.68f, 1.0f));
        ImGui::EndTable();
    }
    ImGui::EndChild();

    // Automated Summary Narrative (auto-height so text & metadata never clip!)
    ImGui::BeginChild("SummaryBox", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextDisabled("AUTOMATED SUMMARY");
    ImGui::Separator();
    if (hasReport) {
        ImGui::TextWrapped("%s", sum.narrative.c_str());
        ImGui::Spacing();
        ImGui::TextWrapped("Checked: %llu  |  Skipped: %llu  |  Access Denied: %llu  |  Duration: %s  |  OS: %s",
                           static_cast<unsigned long long>(sum.totalItemsChecked),
                           static_cast<unsigned long long>(sum.totalSkipped),
                           static_cast<unsigned long long>(sum.totalAccessDenied),
                           str::FormatDurationMs(sum.totalDurationMs).c_str(),
                           sum.osVersion.c_str());
    } else {
        ImGui::TextWrapped("Click 'Quick Scan' or 'Full Forensic Scan' to run upgraded Windows forensic, memory/VAD, kernel driver, USN journal, event log, and stream-proof overlay checks. All actions are strictly read-only.");
    }
    ImGui::EndChild();

    // Module toggles checklist (clean 2-column table with auto scrolling if window is short)
    ImGui::BeginChild("ModuleToggles", ImVec2(0, 0), ImGuiChildFlags_Border);
    ImGui::TextDisabled("ACTIVE SCAN MODULES (CUSTOMIZE ANYTIME)");
    ImGui::Separator();
    if (ImGui::BeginTable("ModToggleTable", 2, ImGuiTableFlags_SizingStretchSame)) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::Checkbox("Anti-VM & Recent Reboot Check", &config_.enableAntiVm);
        ImGui::Checkbox("Hardware DMA, VBS & HVCI Security", &config_.enableDmaHvci);
        ImGui::Checkbox("API Inline Hooks & Syscall Stubs", &config_.enableApiHooks);
        ImGui::Checkbox("Kernel Drivers, BYOVD & Authenticode", &config_.enableKernelDrivers);
        ImGui::Checkbox("BAM, PCA, Prefetch, Amcache & SRUM", &config_.enableExecutionLogs);
        ImGui::Checkbox("NTFS USN Journal Tampering & History", &config_.enableUsnJournal);
        ImGui::Checkbox("Event Logs (1102/104/3079/7045/CI)", &config_.enableEventLogAudit);
        ImGui::TableNextColumn();
        ImGui::Checkbox("Stream-Proof & Hidden Overlays", &config_.enableStreamProofOverlays);
        ImGui::Checkbox("Process Memory / VAD / Manual-Map", &config_.enableMemoryVad);
        ImGui::Checkbox("System Integrity, ROOT Certs & Startup", &config_.enableSystemIntegrity);
        ImGui::Checkbox("Registry Forensics & USB History", &config_.enableRegistryUsb);
        ImGui::Checkbox("Multi-Drive PE, Packer & Macro Scan", &config_.enableStoragePeScan);
        ImGui::Checkbox("Browser History (Opt-In, Native SQLite)", &config_.enableBrowserHistory);
        ImGui::Checkbox("ADB Android Emulator Check (Opt-In)", &config_.enableAdbEmulatorCheck);
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void DashboardApp::renderFindingsTab() {
    std::vector<Finding> items;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        items = liveFindings_;
    }

    const float filterAvail = ImGui::GetContentRegionAvail().x;
    const float spacingX = ImGui::GetStyle().ItemSpacing.x;
    const float bktW = 150.0f;
    const float sevW = 135.0f;
    const float searchW = (std::max)(180.0f, filterAvail - bktW - sevW - spacingX * 2.0f);
    ImGui::SetNextItemWidth(searchW);
    ImGui::InputTextWithHint("##search", "Search title, path, SHA-256, module...", searchFilter_, sizeof(searchFilter_));
    ImGui::SameLine();
    static const char* kBuckets[] = { "All Buckets", "Detects", "Anti-Forensics", "Suspicious", "Warnings", "Integrity" };
    ImGui::SetNextItemWidth(bktW);
    ImGui::Combo("##bkt", &bucketFilter_, kBuckets, IM_ARRAYSIZE(kBuckets));
    ImGui::SameLine();
    static const char* kSevs[] = { "All Severity", "Critical", "High", "Medium", "Low", "Info" };
    ImGui::SetNextItemWidth(sevW);
    ImGui::Combo("##sev", &severityFilter_, kSevs, IM_ARRAYSIZE(kSevs));

    const std::string q = str::ToLowerAscii(searchFilter_);

    const float splitHeight = (std::max)(160.0f, ImGui::GetContentRegionAvail().y - 155.0f);
    ImGui::BeginChild("FindingsSplit", ImVec2(0, splitHeight), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("FindingsTable", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("ID", ImGuiTableColumnFlags_WidthFixed, 82);
        ImGui::TableSetupColumn("Bucket", ImGuiTableColumnFlags_WidthFixed, 110);
        ImGui::TableSetupColumn("Severity", ImGuiTableColumnFlags_WidthFixed, 84);
        ImGui::TableSetupColumn("Title", ImGuiTableColumnFlags_WidthStretch, 2.2f);
        ImGui::TableSetupColumn("Path / Target", ImGuiTableColumnFlags_WidthStretch, 2.0f);
        ImGui::TableHeadersRow();

        for (int i = 0; i < static_cast<int>(items.size()); ++i) {
            const auto& f = items[i];
            if (bucketFilter_ > 0 && std::string(ToString(f.bucket)) != kBuckets[bucketFilter_]) continue;
            if (severityFilter_ == 1 && f.severity != Severity::Critical) continue;
            if (severityFilter_ == 2 && f.severity != Severity::High) continue;
            if (severityFilter_ == 3 && f.severity != Severity::Medium) continue;
            if (severityFilter_ == 4 && f.severity != Severity::Low) continue;
            if (severityFilter_ == 5 && f.severity != Severity::Info) continue;

            if (!q.empty()) {
                const bool match = str::ContainsCaseInsensitive(f.title, q) ||
                                   str::ContainsCaseInsensitive(f.path, q) ||
                                   str::ContainsCaseInsensitive(f.sha256, q) ||
                                   str::ContainsCaseInsensitive(f.module, q);
                if (!match) continue;
            }

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            if (ImGui::Selectable(f.id.c_str(), selectedFinding_ == i, ImGuiSelectableFlags_SpanAllColumns)) {
                selectedFinding_ = i;
            }
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(ToString(f.bucket));
            ImGui::TableNextColumn();
            ImGui::TextColored(ColorForSeverity(f.severity), "%s", ToString(f.severity));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(f.title.c_str());
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", f.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();

    // Detail & Read-Only Actions Panel
    ImGui::BeginChild("FindingDetail", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (selectedFinding_ >= 0 && selectedFinding_ < static_cast<int>(items.size())) {
        const auto& f = items[selectedFinding_];
        ImGui::TextColored(ColorForSeverity(f.severity), "[%s][%s] %s",
                           ToString(f.bucket), ToString(f.severity), f.title.c_str());
        ImGui::TextWrapped("%s", f.description.c_str());
        if (!f.path.empty()) ImGui::TextDisabled("Path: %s", f.path.c_str());
        if (!f.sha256.empty()) ImGui::TextDisabled("SHA-256: %s | Cloud: %s", f.sha256.c_str(), ToString(f.cloudStatus));
        if (!f.recommendation.empty()) ImGui::TextDisabled("Note: %s", f.recommendation.c_str());
        ImGui::Spacing();
        if (!f.sha256.empty()) {
            if (ImGui::Button("Copy SHA-256")) copyToClipboard(f.sha256);
            ImGui::SameLine();
            if (ImGui::Button("Open on VirusTotal")) openVirusTotal(f.sha256);
            ImGui::SameLine();
        }
        if (!f.path.empty() && f.path.find(":\\") != std::string::npos) {
            if (ImGui::Button("Open File Location")) revealInExplorer(f.path);
        }
    } else {
        ImGui::TextDisabled("Select any finding above to inspect full details, copy SHA-256, open VirusTotal, or reveal location in Explorer.");
    }
    ImGui::EndChild();
}

void DashboardApp::renderTimelineTab() {
    std::vector<TimelineEvent> tl;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        tl = report_.timeline;
    }
    ImGui::TextDisabled("Chronological Run History Timeline (%zu event(s))", tl.size());
    ImGui::BeginChild("TimelineBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (tl.empty()) {
        ImGui::Spacing();
        ImGui::TextWrapped("No timestamped execution events collected yet. Run as Administrator to read BAM, Prefetch, and NTFS USN Journal timelines.");
    } else if (ImGui::BeginTable("TLTable", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 150);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 95);
        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 130);
        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch, 2.5f);
        ImGui::TableSetupColumn("Detail", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableHeadersRow();
        for (const auto& t : tl) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextDisabled("%s", t.timestampIso.c_str());
            ImGui::TableNextColumn(); ImGui::TextUnformatted(t.source.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(ColorForSeverity(t.severity), "%s", t.action.c_str());
            ImGui::TableNextColumn(); ImGui::TextUnformatted(t.target.c_str());
            ImGui::TableNextColumn(); ImGui::TextDisabled("%s", t.detail.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void DashboardApp::renderModulesTab() {
    std::vector<ModuleResult> mods;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        mods = report_.modules;
    }
    ImGui::BeginChild("ModsBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("ModsTable", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthStretch, 2.3f);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 118);
        ImGui::TableSetupColumn("Checked", ImGuiTableColumnFlags_WidthFixed, 68);
        ImGui::TableSetupColumn("Skipped", ImGuiTableColumnFlags_WidthFixed, 66);
        ImGui::TableSetupColumn("Denied", ImGuiTableColumnFlags_WidthFixed, 60);
        ImGui::TableSetupColumn("Duration / Detail", ImGuiTableColumnFlags_WidthStretch, 2.5f);
        ImGui::TableHeadersRow();
        for (const auto& m : mods) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", m.moduleName.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(ColorForModuleStatus(m.status), "%s", ToString(m.status));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.itemsChecked));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.itemsSkipped));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.accessDenied));
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s | %s", str::FormatDurationMs(m.durationMs).c_str(), m.statusDetail.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void DashboardApp::renderProcessesTab() {
    if (ImGui::Button("Refresh Running Processes")) refreshProcesses();
    ImGui::SameLine();
    ImGui::Checkbox("Auto-detect Emulators (HD-Player, BlueStacks, LDPlayer, etc.)", &config_.autoDetectEmulators);

    std::lock_guard<std::mutex> lock(dataMutex_);
    ImGui::BeginChild("ProcBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("ProcTable", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Scan", ImGuiTableColumnFlags_WidthFixed, 54);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 76);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 220);
        ImGui::TableSetupColumn("Executable Path", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        for (std::size_t i = 0; i < processes_.size(); ++i) {
            const auto& p = processes_[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            bool sel = selectedProcFlags_[i] != 0;
            if (ImGui::Checkbox(("##p" + std::to_string(p.pid)).c_str(), &sel)) {
                selectedProcFlags_[i] = sel ? 1 : 0;
            }
            ImGui::TableNextColumn(); ImGui::Text("%u", p.pid);
            ImGui::TableNextColumn();
            if (p.isLikelyEmulator) ImGui::TextColored(ImVec4(0.22f, 0.74f, 0.97f, 1.0f), "%s [EMU]", p.name.c_str());
            else ImGui::TextUnformatted(p.name.c_str());
            ImGui::TableNextColumn(); ImGui::TextDisabled("%s", p.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void DashboardApp::renderSettingsTab() {
    ImGui::BeginChild("VtPanel", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextUnformatted("VirusTotal API Key (Session / RAM-Only)");
    ImGui::Separator();
    ImGui::TextWrapped("Your key is kept strictly in volatile RAM for this session only. It is NEVER saved to disk or registry, and is wiped with SecureZeroMemory when cleared or when REGIX closes.");
    ImGui::Spacing();
    ImGui::Checkbox("Enable VirusTotal Hash Enrichment", &config_.enableVirusTotal);
    const float btnW = 100.0f;
    const float keyInputW = (std::max)(200.0f, ImGui::GetContentRegionAvail().x - btnW - ImGui::GetStyle().ItemSpacing.x);
    ImGui::SetNextItemWidth(keyInputW);
    ImGui::InputTextWithHint("##vtkey", "Paste VirusTotal API key for this session...", vtKeyInput_, sizeof(vtKeyInput_), ImGuiInputTextFlags_Password);
    ImGui::SameLine();
    if (ImGui::Button("Clear Key", ImVec2(btnW, 0))) {
        SecureZeroMemory(vtKeyInput_, sizeof(vtKeyInput_));
        config_.vtApiKey.clear();
        toastMessage_ = "VT API key cleared from RAM";
        toastExpireTime_ = ImGui::GetTime() + 2.5;
    }
    ImGui::EndChild();

    ImGui::BeginChild("RulesPanel", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextUnformatted("Custom Rules Engine (JSON / YARA-like)");
    ImGui::Separator();
    const float rulesInputW = (std::max)(200.0f, ImGui::GetContentRegionAvail().x - btnW - ImGui::GetStyle().ItemSpacing.x);
    ImGui::SetNextItemWidth(rulesInputW);
    ImGui::InputTextWithHint("##rules", "Optional path to custom .json or .yar/.yara rules file", rulesPathInput_, sizeof(rulesPathInput_));
    ImGui::SameLine();
    if (ImGui::Button("Browse...", ImVec2(btnW, 0))) {
        const auto p = PromptOpenRulesDialog();
        if (!p.empty()) {
            const std::string utf8 = str::WideToUtf8(p);
            strncpy_s(rulesPathInput_, utf8.c_str(), _TRUNCATE);
        }
    }
    ImGui::EndChild();

    ImGui::BeginChild("PrivacyPanel", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextUnformatted("Privacy & Tuning");
    ImGui::Separator();
    ImGui::Checkbox("Mask Windows username in exported reports (<USER>)", &config_.maskUsernameInExport);
    ImGui::Spacing();
    ImGui::TextDisabled("System32 recently-modified DLL window (days):");
    ImGui::SetNextItemWidth((std::min)(340.0f, ImGui::GetContentRegionAvail().x));
    ImGui::SliderInt("##sys32days", &config_.system32ModifiedDays, 1, 30);
    ImGui::EndChild();
}

void DashboardApp::renderLogsTab() {
    std::vector<LogEntry> logs;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        logs = liveLogs_;
    }
    ImGui::BeginChild("LogScroll", ImVec2(0, 0), ImGuiChildFlags_Border);
    for (const auto& l : logs) {
        const ImVec4 col = (l.level == LogLevel::Error) ? ImVec4(1.0f, 0.3f, 0.43f, 1.0f) :
                           (l.level == LogLevel::Warning) ? ImVec4(1.0f, 0.82f, 0.40f, 1.0f) :
                           ImVec4(0.80f, 0.85f, 0.92f, 1.0f);
        ImGui::TextColored(col, "[%s][%s] %s", l.timestampIso.c_str(), ToString(l.level), l.message.c_str());
    }
    if (scanning_.load()) ImGui::SetScrollHereY(1.0f);
    ImGui::EndChild();
}

void DashboardApp::render() {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::Begin("REGIX_MAIN", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);

    renderSidebar();
    ImGui::SameLine();

    ImGui::BeginChild("ContentPane", ImVec2(0, 0), ImGuiChildFlags_None);
    switch (activeTab_) {
        case Tab::Overview:  renderOverviewTab(); break;
        case Tab::Findings:  renderFindingsTab(); break;
        case Tab::Timeline:  renderTimelineTab(); break;
        case Tab::Modules:   renderModulesTab(); break;
        case Tab::Processes: renderProcessesTab(); break;
        case Tab::Settings:  renderSettingsTab(); break;
        case Tab::Logs:      renderLogsTab(); break;
    }

    if (!toastMessage_.empty() && ImGui::GetTime() < toastExpireTime_) {
        ImGui::SetCursorPos(ImVec2(ImGui::GetWindowWidth() - 340, ImGui::GetWindowHeight() - 42));
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.11f, 0.32f, 0.48f, 0.95f));
        ImGui::BeginChild("Toast", ImVec2(320, 32), ImGuiChildFlags_Border);
        ImGui::TextUnformatted(toastMessage_.c_str());
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }
    ImGui::EndChild();
    ImGui::End();
}

} // namespace regix::ui
