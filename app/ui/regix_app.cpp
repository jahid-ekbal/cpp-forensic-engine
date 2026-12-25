#include "app/ui/regix_app.hpp"
#include "app/ui/widgets.hpp"
#include "core/common/string_util.hpp"
#include "core/engine.hpp"
#include "core/export/exporter.hpp"
#include "core/scanners/scanners.hpp"

#include <commdlg.h>
#include <shellapi.h>
#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace regix::ui {

namespace {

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
    if (GetSaveFileNameW(&ofn)) return std::wstring(fileBuf);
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
    if (GetOpenFileNameW(&ofn)) return std::wstring(fileBuf);
    return {};
}

ImVec4 ColorForSeverity(Severity s, const Palette& p) {
    switch (s) {
        case Severity::Critical: return p.coral;
        case Severity::High:     return p.coralGlow;
        case Severity::Medium:   return p.gold;
        case Severity::Low:      return p.info;
        case Severity::Info:     return p.textMuted;
    }
    return p.textMuted;
}

ImVec4 ColorForModuleStatus(ModuleStatus st, const Palette& p) {
    switch (st) {
        case ModuleStatus::Ok:           return p.emerald;
        case ModuleStatus::Skipped:      return p.textMuted;
        case ModuleStatus::AccessDenied: return p.coralGlow;
        case ModuleStatus::Cancelled:    return p.gold;
        case ModuleStatus::Unavailable:
        case ModuleStatus::Error:        return p.coral;
    }
    return p.textMuted;
}

std::string ModuleStateLabel(const std::vector<ModuleResult>& mods, const char* idContains) {
    for (const auto& m : mods) {
        if (m.moduleId.find(idContains) != std::string::npos ||
            str::ContainsCaseInsensitive(m.moduleName, idContains)) {
            return ToString(m.status);
        }
    }
    return "READY";
}

} // namespace

RegixApp::RegixApp() {
    config_.applyProfile(ScanProfile::Full);
    refreshProcesses();
    theme_.applyImGuiStyle();
}

RegixApp::~RegixApp() {
    stopScan();
    if (worker_.joinable()) worker_.join();
    SecureZeroMemory(vtKeyInput_, sizeof(vtKeyInput_));
    config_.vtApiKey.clear();
}

void RegixApp::setFonts(ImFont* body, ImFont* bold, ImFont* title) {
    fontBody_ = body;
    fontBold_ = bold;
    fontTitle_ = title;
}

void RegixApp::setAssets(ImTextureID iconTex, ImTextureID telemetryTex) {
    iconTex_ = iconTex;
    telemetryTex_ = telemetryTex;
}

void RegixApp::selectTab(int index) {
    if (index >= 0 && index <= static_cast<int>(Tab::Logs)) {
        const auto next = static_cast<Tab>(index);
        if (next != activeTab_) {
            activeTab_ = next;
            tabFade_ = 0.0f;
        }
    }
}

void RegixApp::setDarkMode(bool dark, bool instant) {
    if (instant) theme_.forceSet(dark);
    else theme_.setDarkMode(dark);
    theme_.applyImGuiStyle();
}

void RegixApp::loadReport(ScanReport report) {
    std::lock_guard<std::mutex> lock(dataMutex_);
    report_ = std::move(report);
    liveFindings_ = report_.findings;
    if (!report_.logs.empty()) liveLogs_ = report_.logs;
    currentModule_ = "Complete";
    currentStatus_ = report_.summary.wasCancelled ? "Cancelled" : "Complete";
    progress_.store(1.0f);
    selectedFinding_ = liveFindings_.empty() ? -1 : 0;
}

void RegixApp::selectFinding(int index) {
    selectedFinding_ = index;
}

ImVec4 RegixApp::currentClearColor() const {
    return theme_.palette().bgCanvas;
}

void RegixApp::refreshProcesses() {
    auto list = scanners::ListRunningProcesses();
    std::lock_guard<std::mutex> lock(dataMutex_);
    processes_ = std::move(list);
    selectedProcFlags_.assign(processes_.size(), 0);
}

void RegixApp::startScan(ScanProfile profile) {
    if (scanning_.load()) return;
    if (profile != ScanProfile::Custom) {
        config_.applyProfile(profile);
    } else {
        config_.profile = ScanProfile::Custom;
    }

    ScanConfig cfg = config_;
    cfg.customRulesPath = str::Trim(rulesPathInput_);
    const std::size_t keyLen = std::strlen(vtKeyInput_);
    if (keyLen > 0) cfg.vtApiKey.assign(vtKeyInput_, keyLen);
    else cfg.vtApiKey.clear();

    cfg.targetPids.clear();
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        for (std::size_t i = 0; i < processes_.size() && i < selectedProcFlags_.size(); ++i) {
            if (selectedProcFlags_[i]) cfg.targetPids.push_back(processes_[i].pid);
        }
        report_ = ScanReport{};
        liveFindings_.clear();
        liveLogs_.clear();
        currentModule_ = "Starting";
        currentStatus_ = "Scanning...";
        selectedFinding_ = -1;
    }

    cancelRequested_.store(false);
    progress_.store(0.0f);
    scanning_.store(true);

    worker_ = std::jthread([this, cfg = std::move(cfg)]() mutable {
        ScanCallbacks cb;
        cb.cancelToken = &cancelRequested_;
        cb.onProgress = [this](float p, const std::string& mod, const std::string& st) {
            progress_.store(p);
            std::lock_guard<std::mutex> lock(dataMutex_);
            currentModule_ = mod;
            currentStatus_ = st;
        };
        cb.onLog = [this](LogLevel lvl, const std::string& msg) {
            std::lock_guard<std::mutex> lock(dataMutex_);
            liveLogs_.push_back({ str::NowIso8601(), lvl, msg });
            if (liveLogs_.size() > 1000) liveLogs_.erase(liveLogs_.begin());
        };
        cb.onFinding = [this](const Finding& f) {
            std::lock_guard<std::mutex> lock(dataMutex_);
            liveFindings_.push_back(f);
        };

        ForensicEngine engine;
        ScanReport done = engine.run(cfg, cb);
        cfg.vtApiKey.clear();

        {
            std::lock_guard<std::mutex> lock(dataMutex_);
            report_ = std::move(done);
            liveFindings_ = report_.findings;
            currentModule_ = "Complete";
            currentStatus_ = report_.summary.wasCancelled ? "Cancelled" : "Complete";
        }
        progress_.store(1.0f);
        scanning_.store(false);
    });
}

void RegixApp::stopScan() {
    if (scanning_.load()) {
        cancelRequested_.store(true);
        std::lock_guard<std::mutex> lock(dataMutex_);
        currentStatus_ = "Stopping...";
    }
}

void RegixApp::copyToClipboard(const std::string& text) {
    if (text.empty() || !OpenClipboard(nullptr)) return;
    EmptyClipboard();
    const std::wstring w = str::Utf8ToWide(text);
    const SIZE_T bytes = (w.size() + 1) * sizeof(wchar_t);
    if (HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes)) {
        if (void* ptr = GlobalLock(mem)) {
            std::memcpy(ptr, w.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        }
    }
    CloseClipboard();
    toastMessage_ = "Copied to clipboard";
    toastExpireTime_ = ImGui::GetTime() + 2.5;
}

void RegixApp::openVirusTotal(const std::string& sha256) {
    if (sha256.empty()) return;
    const std::wstring url = L"https://www.virustotal.com/gui/file/" + str::Utf8ToWide(sha256);
    ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void RegixApp::revealInExplorer(const std::string& utf8Path) {
    if (utf8Path.empty()) return;
    const std::wstring wpath = str::NormalizeWindowsPath(str::Utf8ToWide(utf8Path));
    const std::wstring param = L"/select,\"" + wpath + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
}

void RegixApp::exportReport(int formatIndex) {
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

void RegixApp::renderSidebar(float width) {
    const Palette& p = theme_.palette();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(6, 4));
    ImGui::BeginChild("LeftRail", ImVec2(width, 0), ImGuiChildFlags_None);

    // Clean, minimal brand lockup with custom embedded REGIX icon
    ImDrawList* sideDl = ImGui::GetWindowDrawList();
    const ImVec2 logoPos = ImGui::GetCursorScreenPos();
    if (iconTex_ != 0) {
        sideDl->AddImageRounded(iconTex_, logoPos, ImVec2(logoPos.x + 30.0f, logoPos.y + 30.0f),
                                ImVec2(0, 0), ImVec2(1, 1), IM_COL32_WHITE, 8.0f);
    } else {
        widgets::DrawRegixLogoMark(sideDl, logoPos, 30.0f, p);
    }
    ImGui::SetCursorScreenPos(ImVec2(logoPos.x + 38.0f, logoPos.y + 5.0f));
    if (fontBold_) ImGui::PushFont(fontBold_);
    ImGui::TextColored(p.text, "REGIX");
    if (fontBold_) ImGui::PopFont();
    ImGui::Dummy(ImVec2(0, 12));

    // Counts for minimal micro badges
    int detectN = 0, findingsN = 0;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        detectN = report_.summary.detectsCount + report_.summary.antiForensicsCount;
        findingsN = static_cast<int>(liveFindings_.size());
    }
    char findBadge[16]{};
    std::snprintf(findBadge, sizeof(findBadge), "%d", findingsN);

    auto switchTab = [&](Tab t) {
        if (activeTab_ != t) { activeTab_ = t; tabFade_ = 0.0f; }
    };

    if (widgets::PillNavButton("Overview", nullptr, activeTab_ == Tab::Overview, p, ToU32(p.cardMuted), ToU32(p.textSecondary),
                               "Main forensic dashboard & live telemetry", 38.0f))
        switchTab(Tab::Overview);
    if (widgets::PillNavButton("Findings", findingsN > 0 ? findBadge : nullptr, activeTab_ == Tab::Findings, p,
                               detectN > 0 ? ToU32(p.coral, 0.2f) : ToU32(p.cardMuted),
                               detectN > 0 ? ToU32(p.coral) : ToU32(p.textSecondary),
                               "Search & inspect all flagged items", 38.0f))
        switchTab(Tab::Findings);
    if (widgets::PillNavButton("Timeline", nullptr, activeTab_ == Tab::Timeline, p, ToU32(p.cardMuted), ToU32(p.textSecondary),
                               "Chronological execution & event history", 38.0f))
        switchTab(Tab::Timeline);
    if (widgets::PillNavButton("Modules", nullptr, activeTab_ == Tab::Modules, p, ToU32(p.cardMuted), ToU32(p.textSecondary),
                               "Status and timing of all 14 engines", 38.0f))
        switchTab(Tab::Modules);
    if (widgets::PillNavButton("Processes", nullptr, activeTab_ == Tab::Processes, p, ToU32(p.cardMuted), ToU32(p.textSecondary),
                               "Select target processes or emulators for VAD scan", 38.0f))
        switchTab(Tab::Processes);
    if (widgets::PillNavButton("Settings", std::strlen(vtKeyInput_) > 0 ? "VT" : nullptr,
                               activeTab_ == Tab::Settings, p, ToU32(p.emeraldSoft), ToU32(p.emeraldDeep),
                               "RAM-only VirusTotal key, rules & module toggles", 38.0f))
        switchTab(Tab::Settings);
    if (widgets::PillNavButton("Logs", nullptr, activeTab_ == Tab::Logs, p, ToU32(p.cardMuted), ToU32(p.textSecondary),
                               "Live diagnostic console output", 38.0f))
        switchTab(Tab::Logs);

    // Bottom Session Status Card (matches reference "Day Shift - Live / Dr. Elena Vance / Open Shift Handover")
    const float cardH = 136.0f;
    const float remainY = ImGui::GetContentRegionAvail().y;
    if (remainY > cardH + 12.0f) {
        ImGui::Dummy(ImVec2(0, remainY - cardH - 6.0f));
    }

    ImGui::PushStyleColor(ImGuiCol_ChildBg, p.card);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 18.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12, 12));
    ImGui::BeginChild("SideFooter", ImVec2(0, cardH), ImGuiChildFlags_Border);
    const bool isAdmin = scanners::IsCurrentProcessAdmin();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 bp = ImGui::GetCursorScreenPos();
    widgets::DrawPillBadge(dl, bp, isAdmin ? "Admin Live" : "Standard Mode",
                           isAdmin ? ToU32(p.lime) : ToU32(p.coralGlow, 0.22f),
                           isAdmin ? ToU32(p.limeText) : ToU32(p.coralGlow), 8.0f, 2.5f);
    ImGui::Dummy(ImVec2(0, 24));
    ImGui::TextColored(p.text, "REGIX v7.0");
    ImGui::TextColored(p.textMuted, "Read-Only Safe Engine");
    ImGui::Dummy(ImVec2(0, 6));
    if (widgets::ActionPillButton("Open Live Logs >", p, false, "Inspect real-time scanner logs", 30.0f)) {
        activeTab_ = Tab::Logs;
        tabFade_ = 0.0f;
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

void RegixApp::renderOverviewBento(
    const ScanSummary& sum, bool hasReport,
    const std::vector<Finding>& findings, const std::vector<ModuleResult>& mods) {
    const Palette& p = theme_.palette();
    const float availW = ImGui::GetContentRegionAvail().x;
    const float gap = 12.0f;

    // ------------------------------------------------------------------
    // Top Header Row: Title + Animated Dark/Light Toggle + Quick Tiles
    // ------------------------------------------------------------------
    {
        ImGui::BeginGroup();
        if (fontTitle_) ImGui::PushFont(fontTitle_);
        ImGui::TextColored(p.text, "%s", hasReport ? sum.hostName.c_str() : "REGIX Core Engine");
        if (fontTitle_) ImGui::PopFont();
        ImGui::SameLine(0, 10);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 pp = ImGui::GetCursorScreenPos();
        widgets::DrawPillBadge(dl, ImVec2(pp.x, pp.y + 4.0f),
                               hasReport ? sum.osVersion.c_str() : "Windows x64  |  Read-Only",
                               ToU32(p.card), ToU32(p.textSecondary), 10.0f, 3.5f);
        ImGui::EndGroup();

        // Right-aligned Motion-Primitives Animated Theme Toggle!
        const float toggleW = 68.0f;
        ImGui::SameLine(std::max(340.0f, ImGui::GetWindowContentRegionMax().x - toggleW - 8.0f));
        widgets::AnimatedThemeToggle("main_theme_toggle", theme_, toggleW, 32.0f);
    }

    ImGui::Dummy(ImVec2(0, 2));

    // Dot-matrix KPI Strip (matches reference "106 Total | 80 Stable | 21 Monitor | 5 Critical")
    {
        const float stripH = 54.0f;
        const ImVec2 sp = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        const int totalF = static_cast<int>(findings.size());
        const int okMods = static_cast<int>(std::count_if(mods.begin(), mods.end(),
                                                          [](const ModuleResult& m) { return m.status == ModuleStatus::Ok; }));
        const int warnN = sum.warningsCount + sum.suspiciousCount;
        const int critN = sum.detectsCount + sum.antiForensicsCount;

        struct KpiSlot { int val; const char* tag; ImU32 bg; ImU32 fg; };
        const KpiSlot slots[4] = {
            { hasReport ? totalF : 14, hasReport ? "Total" : "Modules", ToU32(p.lime), ToU32(p.limeText) },
            { hasReport ? okMods : 0,  "Clean",   ToU32(p.card), ToU32(p.textSecondary) },
            { hasReport ? warnN : 0,   "Monitor", ToU32(p.card), ToU32(p.textSecondary) },
            { hasReport ? critN : 0,   "Critical",ToU32(p.coral, 0.22f), ToU32(p.coral) }
        };

        // Leave room on the right for 2 compact reference quick tiles (Export + Live Scan)
        const float kpiAreaW = availW * 0.68f;
        const float slotW = kpiAreaW / 4.0f;
        for (int i = 0; i < 4; ++i) {
            char num[16]{};
            std::snprintf(num, sizeof(num), "%d", slots[i].val);
            const ImVec2 np(sp.x + i * slotW, sp.y + 8.0f);
            widgets::DrawDotMatrixText(dl, np, num, 28.0f, ToU32(p.text));
            const float nw = widgets::MeasureDotMatrixText(num, 28.0f);
            widgets::DrawPillBadge(dl, ImVec2(np.x + nw + 6.0f, np.y + 2.0f), slots[i].tag, slots[i].bg, slots[i].fg, 8.0f, 2.5f);
        }

        // Right-side Quick Action Tiles (White "Export +" & Pink radial pulse "Live Scan")
        const float tileW = std::min(126.0f, (availW - kpiAreaW - gap * 2.0f) * 0.5f);
        if (tileW >= 82.0f) {
            const float tileH = 74.0f;
            const ImVec2 t1(sp.x + availW - tileW * 2.0f - gap, sp.y - 4.0f);
            const ImVec2 t2(sp.x + availW - tileW, sp.y - 4.0f);

            // Tile 1: White Export tile
            ImGui::SetCursorScreenPos(t1);
            if (ImGui::InvisibleButton("tile_export", ImVec2(tileW, tileH))) {
                ImGui::OpenPopup("export_menu");
            }
            const bool h1 = ImGui::IsItemHovered();
            dl->AddRectFilled(ImVec2(t1.x, t1.y + 3), ImVec2(t1.x + tileW, t1.y + tileH + 3), ToU32(p.shadow), 18.0f);
            dl->AddRectFilled(t1, ImVec2(t1.x + tileW, t1.y + tileH), ToU32(h1 ? p.cardAlt : p.card), 18.0f);
            dl->AddRect(t1, ImVec2(t1.x + tileW, t1.y + tileH), ToU32(p.borderSoft), 18.0f, 0, 1.0f);
            dl->AddText(ImVec2(t1.x + 12, t1.y + 12), ToU32(p.text), "Export");
            dl->AddText(ImVec2(t1.x + 12, t1.y + 28), ToU32(p.textMuted), "HTML / JSON");
            dl->AddCircleFilled(ImVec2(t1.x + tileW - 18, t1.y + 18), 10.0f, ToU32(p.pillBg), 20);
            dl->AddText(ImVec2(t1.x + tileW - 22, t1.y + 10), ToU32(p.textSecondary), "+");

            if (ImGui::BeginPopup("export_menu")) {
                if (ImGui::MenuItem("Export HTML Report")) exportReport(0);
                if (ImGui::MenuItem("Export JSON Report")) exportReport(1);
                if (ImGui::MenuItem("Export CSV Report")) exportReport(2);
                if (ImGui::MenuItem("Export TXT Report")) exportReport(3);
                ImGui::EndPopup();
            }

            // Tile 2: Pink radial pulse Live Scan tile (click to start/stop!)
            ImGui::SetCursorScreenPos(t2);
            if (ImGui::InvisibleButton("tile_scan", ImVec2(tileW, tileH))) {
                if (scanning_.load()) stopScan();
                else startScan(ScanProfile::Full);
            }
            widgets::DrawRoundedGradientCard(
                dl, t2, ImVec2(t2.x + tileW, t2.y + tileH), 18.0f,
                ToU32(p.pinkCardTop), ToU32(p.rose), ToU32(p.roseDeep), ToU32(p.pinkCardBot), &p);
            widgets::DrawPulseConcentric(dl, ImVec2(t2.x + tileW * 0.5f, t2.y + tileH * 0.58f), 28.0f, animTime_, scanning_.load());
            dl->AddText(ImVec2(t2.x + 12, t2.y + 10), IM_COL32(255, 255, 255, 245), scanning_.load() ? "Stop Scan" : "Live Scan");
        }

        // Advance cursor below KPI strip & right tiles
        ImGui::SetCursorScreenPos(ImVec2(sp.x, sp.y + stripH));
        // Progress pill strip (matches slim horizontal status bar under dot numbers!)
        const float barW = kpiAreaW;
        const ImVec2 bp = ImGui::GetCursorScreenPos();
        dl->AddRectFilled(bp, ImVec2(bp.x + barW, bp.y + 24.0f), ToU32(p.card), 12.0f);
        dl->AddRect(bp, ImVec2(bp.x + barW, bp.y + 24.0f), ToU32(p.borderSoft), 12.0f, 0, 1.0f);
        const float fill = std::clamp(progress_.load(), 0.0f, 1.0f);
        if (fill > 0.01f) {
            dl->AddRectFilled(ImVec2(bp.x + 3, bp.y + 3), ImVec2(bp.x + 3 + (barW - 6) * fill, bp.y + 21.0f),
                              ToU32(scanning_.load() ? p.emerald : p.emeraldSoft), 9.0f);
        }
        std::string statusLine;
        {
            std::lock_guard<std::mutex> lock(dataMutex_);
            statusLine = scanning_.load()
                             ? ("Scanning: " + currentModule_)
                             : (hasReport ? ("Verdict: " + std::string(ToString(sum.verdict)) + "  |  " + str::FormatDurationMs(sum.totalDurationMs) +
                                             "  |  " + std::to_string(sum.totalItemsChecked) + " checked")
                                          : "Ready  |  Click Live Scan or choose a profile below");
        }
        dl->AddText(ImVec2(bp.x + 12.0f, bp.y + 4.5f), ToU32(p.textSecondary), statusLine.c_str());
        ImGui::Dummy(ImVec2(barW, 30.0f));
    }

    // ------------------------------------------------------------------
    // Row 1: Two Hero Gradient Cards + White Quick Action Card
    // ------------------------------------------------------------------
    {
        const float cardH = 166.0f;
        const float wGreen = (availW - gap * 2.0f) * 0.36f;
        const float wPulse = (availW - gap * 2.0f) * 0.37f;
        const float wWhite = availW - wGreen - wPulse - gap * 2.0f;
        const ImVec2 r1 = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        // Card 1: Green "Integrity Score"
        const int integrityScore = hasReport ? std::clamp(100 - sum.riskScore, 0, 100) : 100;
        const ImVec2 g0 = r1;
        const ImVec2 g1(g0.x + wGreen, g0.y + cardH);
        widgets::DrawRoundedGradientCard(dl, g0, g1, 20.0f,
                                         ToU32(p.greenCardTopL), ToU32(p.greenCardTopR),
                                         ToU32(p.greenCardBotR), ToU32(p.greenCardBotL), &p);
        const char* gTitle = "Integrity Score";
        const ImVec2 gts = ImGui::CalcTextSize(gTitle);
        dl->AddText(ImVec2(g0.x + (wGreen - gts.x) * 0.5f, g0.y + 14.0f), IM_COL32(255, 255, 255, 235), gTitle);
        char scoreStr[16]{};
        std::snprintf(scoreStr, sizeof(scoreStr), "%d", integrityScore);
        const float sw = widgets::MeasureDotMatrixText(scoreStr, 44.0f);
        widgets::DrawDotMatrixText(dl, ImVec2(g0.x + (wGreen - sw) * 0.5f, g0.y + 44.0f), scoreStr, 44.0f, IM_COL32(255, 255, 255, 250));
        const char* gSub = hasReport ? ToString(sum.verdict) : "READY";
        const ImVec2 gss = ImGui::CalcTextSize(gSub);
        dl->AddText(ImVec2(g0.x + (wGreen - gss.x) * 0.5f, g0.y + 96.0f), IM_COL32(255, 255, 255, 215), gSub);
        widgets::DrawDottedEqualizer(dl, ImVec2(g0.x + 14, g0.y + 116), ImVec2(g1.x - 14, g1.y - 12),
                                     integrityScore, animTime_, IM_COL32(255, 255, 255, 225));

        // Card 2: Coral-Steel "Risk Pulse"
        const ImVec2 c0(g1.x + gap, r1.y);
        const ImVec2 c1(c0.x + wPulse, c0.y + cardH);
        widgets::DrawRoundedGradientCard(dl, c0, c1, 20.0f,
                                         ToU32(p.pulseCardTopL), ToU32(p.pulseCardTopR),
                                         ToU32(p.pulseCardBotR), ToU32(p.pulseCardBotL), &p);
        widgets::DrawRadialGlow(dl, ImVec2(c0.x + wPulse * 0.52f, c0.y + cardH * 0.45f), 85.0f, ToU32(p.coralGlow, 0.9f), 16);
        dl->AddText(ImVec2(c0.x + 16, c0.y + 14), IM_COL32(255, 255, 255, 235), "Threat Risk Pulse");
        char riskStr[16]{};
        std::snprintf(riskStr, sizeof(riskStr), "%d", hasReport ? sum.riskScore : 0);
        widgets::DrawDotMatrixText(dl, ImVec2(c0.x + 16, c0.y + 44), riskStr, 36.0f, IM_COL32(255, 255, 255, 248));
        dl->AddText(ImVec2(c0.x + 16 + widgets::MeasureDotMatrixText(riskStr, 36.0f) + 6.0f, c0.y + 62),
                    IM_COL32(255, 255, 255, 210), "/ 100");
        widgets::DrawWaveform(dl, ImVec2(c0.x + 10, c0.y + 92), ImVec2(c1.x - 10, c1.y - 16),
                              hasReport ? sum.riskScore : 15, animTime_,
                              IM_COL32(255, 255, 255, 220), ToU32(p.lime));

        // Card 3: White "Scan Profile & Actions"
        const ImVec2 w0(c1.x + gap, r1.y);
        const ImVec2 w1(w0.x + wWhite, w0.y + cardH);
        dl->AddRectFilled(ImVec2(w0.x, w0.y + 3), ImVec2(w1.x, w1.y + 3), ToU32(p.shadow), 20.0f);
        dl->AddRectFilled(w0, w1, ToU32(p.card), 20.0f);
        dl->AddRect(w0, w1, ToU32(p.borderSoft), 20.0f, 0, 1.0f);
        dl->AddText(ImVec2(w0.x + 16, w0.y + 14), ToU32(p.text), "Scan Profile");
        dl->AddText(ImVec2(w0.x + 16, w0.y + 38), ToU32(p.textMuted),
                    std::strlen(vtKeyInput_) > 0 ? "VT Key: RAM Session" : "VT Key: Offline Mode");
        ImGui::SetCursorScreenPos(ImVec2(w0.x + 14, w0.y + 64));
        if (widgets::ActionPillButton("Quick Scan", p, false, "Fast audit skipping full disk PE crawl", 30.0f)) startScan(ScanProfile::Quick);
        ImGui::SetCursorScreenPos(ImVec2(w0.x + 14, w0.y + 100));
        if (widgets::ActionPillButton("VT / Settings", p, false, "Configure RAM-only VirusTotal key & rules", 30.0f)) {
            activeTab_ = Tab::Settings;
            tabFade_ = 0.0f;
        }
        // Small lime status indicator bar
        const ImVec2 bar0(w0.x + 16, w1.y - 22);
        dl->AddRectFilled(bar0, ImVec2(w1.x - 16, bar0.y + 6), ToU32(p.cardMuted), 3.0f);
        dl->AddRectFilled(bar0, ImVec2(bar0.x + (wWhite - 32.0f) * (hasReport ? 0.85f : 0.3f), bar0.y + 6), ToU32(p.lime), 3.0f);

        ImGui::SetCursorScreenPos(ImVec2(r1.x, r1.y + cardH + gap));
    }

    // ------------------------------------------------------------------
    // Row 2: 3 Compact White Bento Cards (Cleaning / Coverage / System)
    // ------------------------------------------------------------------
    {
        const float cardH = 148.0f;
        const float cw = (availW - gap * 2.0f) / 3.0f;
        const ImVec2 r2 = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        auto whiteCard = [&](int idx) {
            const ImVec2 a(r2.x + idx * (cw + gap), r2.y);
            const ImVec2 b(a.x + cw, a.y + cardH);
            dl->AddRectFilled(ImVec2(a.x, a.y + 3), ImVec2(b.x, b.y + 3), ToU32(p.shadow), 20.0f);
            dl->AddRectFilled(a, b, ToU32(p.card), 20.0f);
            dl->AddRect(a, b, ToU32(p.borderSoft), 20.0f, 0, 1.0f);
            return std::pair<ImVec2, ImVec2>{ a, b };
        };

        // Card A: Cleaning Score with vertical gradient pill gauge
        {
            auto [a, b] = whiteCard(0);
            dl->AddText(ImVec2(a.x + 16, a.y + 14), ToU32(p.text), "Cleaning Score");
            char cs[16]{};
            std::snprintf(cs, sizeof(cs), "%d%%", hasReport ? sum.cleaningScore : 0);
            widgets::DrawDotMatrixText(dl, ImVec2(a.x + 16, a.y + 52), cs, 32.0f, ToU32(p.text));
            dl->AddText(ImVec2(a.x + 16, a.y + 98), ToU32(p.textMuted),
                        sum.cleaningScore >= 40 ? "Review log tampering" : "No cleaning detected");
            const ImVec2 pill0(b.x - 42, a.y + 20);
            const ImVec2 pill1(b.x - 16, b.y - 16);
            widgets::DrawRoundedGradientCard(dl, pill0, pill1, 13.0f,
                                             ToU32(p.coralGlow), ToU32(p.coral),
                                             ToU32(p.steel, 0.35f), ToU32(p.steel, 0.35f));
            const float lvl = 1.0f - std::clamp(static_cast<float>(hasReport ? sum.cleaningScore : 8) / 100.0f, 0.08f, 0.92f);
            const float my = pill0.y + (pill1.y - pill0.y) * lvl;
            dl->AddCircleFilled(ImVec2((pill0.x + pill1.x) * 0.5f, my), 4.5f, ToU32(p.lime), 16);
        }

        // Card B: Module Coverage with concentric multi-color dot ring
        {
            auto [a, b] = whiteCard(1);
            dl->AddText(ImVec2(a.x + 16, a.y + 14), ToU32(p.text), "Module Ring");
            const int okMods = static_cast<int>(std::count_if(mods.begin(), mods.end(),
                                                              [](const ModuleResult& m) { return m.status == ModuleStatus::Ok; }));
            const ImVec2 ctr(a.x + cw * 0.5f, a.y + cardH * 0.56f);
            widgets::DrawRadialDotRing(dl, ctr, 44.0f, p, hasReport ? (static_cast<float>(okMods) / 14.0f) : 0.78f, animTime_);
            char ms[16]{};
            std::snprintf(ms, sizeof(ms), "%d", hasReport ? okMods : 14);
            const float mw = widgets::MeasureDotMatrixText(ms, 24.0f);
            widgets::DrawDotMatrixText(dl, ImVec2(ctr.x - mw * 0.5f, ctr.y - 12.0f), ms, 24.0f, ToU32(p.text));
        }

        // Card C: Integrity Balance stepped chart
        {
            auto [a, b] = whiteCard(2);
            dl->AddText(ImVec2(a.x + 16, a.y + 14), ToU32(p.text), "Checks Executed");
            char chk[24]{};
            std::snprintf(chk, sizeof(chk), "%llu", static_cast<unsigned long long>(sum.totalItemsChecked));
            widgets::DrawDotMatrixText(dl, ImVec2(a.x + 16, a.y + 44), chk, 26.0f, ToU32(p.text));
            widgets::DrawSteppedChart(dl, ImVec2(a.x + 14, a.y + 84), ImVec2(b.x - 14, b.y - 14),
                                      ToU32(p.emerald), ToU32(p.emerald, 0.14f), ToU32(p.emerald));
        }

        ImGui::SetCursorScreenPos(ImVec2(r2.x, r2.y + cardH + gap));
    }

    // ------------------------------------------------------------------
    // Row 3: Priority Findings Queue (Top 3 cards + Dark Pill CTA)
    // ------------------------------------------------------------------
    {
        ImGui::TextColored(p.text, "Priority Findings Queue");
        ImGui::SameLine(ImGui::GetContentRegionMax().x - 270.0f);
        if (widgets::ActionPillButton("See All Findings", p, false, "Open full searchable findings table", 30.0f)) {
            activeTab_ = Tab::Findings;
            tabFade_ = 0.0f;
        }
        ImGui::SameLine();
        if (widgets::ActionPillButton(scanning_.load() ? "Stop Scan" : "Full Scan ->", p, true,
                                      "Run complete forensic, driver, memory & PE audit", 30.0f)) {
            if (scanning_.load()) stopScan();
            else startScan(ScanProfile::Full);
        }

        ImGui::Dummy(ImVec2(0, 2));
        const float qH = 126.0f;
        const float qw = (availW - gap * 2.0f) / 3.0f;
        const ImVec2 qPos = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        // Sort top 3 indices by severity descending
        std::vector<int> order;
        order.reserve(findings.size());
        for (int i = 0; i < static_cast<int>(findings.size()); ++i) order.push_back(i);
        std::sort(order.begin(), order.end(), [&](int a, int b) {
            return static_cast<int>(findings[a].severity) > static_cast<int>(findings[b].severity);
        });

        for (int slot = 0; slot < 3; ++slot) {
            const ImVec2 a(qPos.x + slot * (qw + gap), qPos.y);
            const ImVec2 b(a.x + qw, a.y + qH);
            dl->AddRectFilled(ImVec2(a.x, a.y + 3), ImVec2(b.x, b.y + 3), ToU32(p.shadow), 20.0f);
            dl->AddRectFilled(a, b, ToU32(p.card), 20.0f);
            dl->AddRect(a, b, ToU32(p.borderSoft), 20.0f, 0, 1.0f);

            if (slot < static_cast<int>(order.size())) {
                const int idx = order[slot];
                const auto& f = findings[idx];
                const ImVec4 sc = ColorForSeverity(f.severity, p);
                widgets::DrawPillBadge(dl, ImVec2(a.x + 14, a.y + 14), ToString(f.severity), ToU32(sc, 0.2f), ToU32(sc), 8.0f, 2.5f);
                ImGui::PushClipRect(ImVec2(a.x + 12, a.y + 42), ImVec2(b.x - 12, b.y - 40), true);
                dl->AddText(ImVec2(a.x + 14, a.y + 44), ToU32(p.text), f.title.c_str());
                dl->AddText(ImVec2(a.x + 14, a.y + 66), ToU32(p.textMuted), f.module.c_str());
                ImGui::PopClipRect();
                ImGui::SetCursorScreenPos(ImVec2(b.x - 86, b.y - 38));
                if (widgets::ActionPillButton(("Inspect##" + std::to_string(slot)).c_str(), p, false,
                                              "Jump to finding details & actions", 26.0f)) {
                    selectedFinding_ = idx;
                    activeTab_ = Tab::Findings;
                    tabFade_ = 0.0f;
                }
            } else {
                dl->AddText(ImVec2(a.x + 16, a.y + 46), ToU32(p.textMuted),
                            hasReport ? "No additional priority finding" : "Run a scan to populate queue");
            }
        }
        ImGui::SetCursorScreenPos(ImVec2(qPos.x, qPos.y + qH + 6.0f));
    }
}

void RegixApp::renderTelemetryPanel(float width, const ScanSummary& sum, bool hasReport, const std::vector<ModuleResult>& mods) {
    const Palette& p = theme_.palette();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, p.card);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 22.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16, 16));
    ImGui::BeginChild("RightTelemetry", ImVec2(width, 0), ImGuiChildFlags_Border);

    if (fontBold_) ImGui::PushFont(fontBold_);
    ImGui::TextColored(p.text, "System Telemetry");
    if (fontBold_) ImGui::PopFont();
    ImGui::TextColored(p.textMuted, "%s", hasReport ? sum.hostName.c_str() : "Waiting for scan...");

    const float iw = ImGui::GetContentRegionAvail().x;
    const float radarH = 260.0f;
    const ImVec2 rp = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();

    // Soft radar backdrop card with custom frosted-glass 3D sculpture asset + animated sweep!
    dl->AddRectFilled(rp, ImVec2(rp.x + iw, rp.y + radarH), ToU32(p.cardAlt), 20.0f);
    const ImVec2 ctr(rp.x + iw * 0.5f, rp.y + radarH * 0.52f);
    if (telemetryTex_ != 0) {
        const float imgAlpha = 1.0f - theme_.progress() * 0.62f; // crisp bright glass in light, moody subtle glass in dark
        const ImU32 tint = IM_COL32(255, 255, 255, static_cast<int>(std::clamp(imgAlpha, 0.25f, 1.0f) * 255));
        dl->AddImageRounded(telemetryTex_, rp, ImVec2(rp.x + iw, rp.y + radarH),
                            ImVec2(0.0f, 0.04f), ImVec2(1.0f, 0.96f), tint, 20.0f);
        dl->AddRectFilled(rp, ImVec2(rp.x + iw, rp.y + radarH),
                          ToU32(p.cardAlt, theme_.progress() * 0.35f), 20.0f);
    }
    widgets::DrawRadialGlow(dl, ctr, 78.0f, ToU32(p.lime, 0.65f), 14);
    widgets::DrawRadarSweep(dl, ctr, 84.0f, animTime_, ToU32(p.emerald), scanning_.load());
    dl->AddCircle(ctr, 50.0f, ToU32(p.emerald, 0.38f), 40, 1.1f);
    dl->AddCircleFilled(ctr, 7.0f, ToU32(p.lime), 20);
    dl->AddCircle(ctr, 13.0f, ToU32(p.emerald, 0.78f), 24, 1.8f);

    // 4 floating mini status cards around radar
    auto miniBadge = [&](ImVec2 pos, const char* title, const std::string& state) {
        const ImVec2 sz(iw * 0.44f, 44.0f);
        dl->AddRectFilled(ImVec2(pos.x, pos.y + 2), ImVec2(pos.x + sz.x, pos.y + sz.y + 2), ToU32(p.shadow), 12.0f);
        dl->AddRectFilled(pos, ImVec2(pos.x + sz.x, pos.y + sz.y), ToU32(p.card), 12.0f);
        dl->AddRect(pos, ImVec2(pos.x + sz.x, pos.y + sz.y), ToU32(p.borderSoft), 12.0f, 0, 1.0f);
        dl->AddText(ImVec2(pos.x + 10, pos.y + 6), ToU32(p.textSecondary), title);
        const ImU32 sc = (state == "OK") ? ToU32(p.emerald) : (state == "ACCESS_DENIED" ? ToU32(p.coralGlow) : ToU32(p.textMuted));
        dl->AddText(ImVec2(pos.x + 10, pos.y + 22), sc, state.c_str());
    };
    miniBadge(ImVec2(rp.x + 10, rp.y + 18), "API Hooks", ModuleStateLabel(mods, "api_hooks"));
    miniBadge(ImVec2(rp.x + iw - iw * 0.44f - 10, rp.y + 18), "Drivers", ModuleStateLabel(mods, "kernel_drivers"));
    miniBadge(ImVec2(rp.x + 10, rp.y + radarH - 62), "Overlays", ModuleStateLabel(mods, "stream_proof"));
    miniBadge(ImVec2(rp.x + iw - iw * 0.44f - 10, rp.y + radarH - 62), "USN Log", ModuleStateLabel(mods, "usn_journal"));

    ImGui::Dummy(ImVec2(iw, radarH + 10.0f));

    // Timeline green pill bar
    const ImVec2 tp = ImGui::GetCursorScreenPos();
    widgets::DrawRoundedGradientCard(dl, tp, ImVec2(tp.x + iw, tp.y + 30.0f), 15.0f,
                                     ToU32(p.greenCardTopR), ToU32(p.steel), ToU32(p.greenCardBotR), ToU32(p.greenCardBotL));
    widgets::DrawPillBadge(dl, ImVec2(tp.x + iw * 0.36f, tp.y + 5.0f), "NOW", ToU32(p.lime), ToU32(p.limeText), 10.0f, 2.5f);
    ImGui::Dummy(ImVec2(iw, 42.0f));

    // Bottom 2 gradient mini-cards (Gold Uptime + Teal/Coral Coverage)
    const float gh = 112.0f;
    const float half = (iw - 10.0f) * 0.5f;
    const ImVec2 bp = ImGui::GetCursorScreenPos();

    // Gold Card: Uptime
    widgets::DrawRoundedGradientCard(dl, bp, ImVec2(bp.x + half, bp.y + gh), 18.0f,
                                     ToU32(p.goldCardTop), ToU32(p.gold), ToU32(p.goldCardBot), ToU32(p.goldDeep));
    dl->AddText(ImVec2(bp.x + 12, bp.y + 10), IM_COL32(255, 255, 255, 235), "Uptime");
    dl->AddText(ImVec2(bp.x + 12, bp.y + 30), IM_COL32(255, 255, 255, 250), str::FormatUptime(scanners::GetSystemUptimeSeconds()).c_str());
    widgets::DrawGoldWaves(dl, ImVec2(bp.x + 8, bp.y + 58), ImVec2(bp.x + half - 8, bp.y + gh - 12),
                           animTime_, IM_COL32(255, 255, 255, 220), ToU32(p.lime));

    // Coral-Slate Card: Coverage arc gauge
    const ImVec2 ap(bp.x + half + 10.0f, bp.y);
    widgets::DrawRoundedGradientCard(dl, ap, ImVec2(ap.x + half, ap.y + gh), 18.0f,
                                     ToU32(p.pulseCardTopL), ToU32(p.pulseCardTopR), ToU32(p.tealDeep), ToU32(p.pulseCardBotL));
    dl->AddText(ImVec2(ap.x + 12, ap.y + 10), IM_COL32(255, 255, 255, 235), "Coverage");
    const int okCount = static_cast<int>(std::count_if(mods.begin(), mods.end(),
                                                       [](const ModuleResult& m) { return m.status == ModuleStatus::Ok; }));
    widgets::DrawArcGauge(dl, ImVec2(ap.x + half * 0.5f, ap.y + gh - 18.0f), 34.0f,
                          hasReport ? (static_cast<float>(okCount) / 14.0f) : 0.7f,
                          IM_COL32(255, 255, 255, 90), ToU32(p.lime), IM_COL32(255, 255, 255, 250));

    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

void RegixApp::renderFindingsView() {
    const Palette& p = theme_.palette();
    std::vector<Finding> items;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        items = liveFindings_;
    }

    const float filterAvail = ImGui::GetContentRegionAvail().x;
    const float sx = ImGui::GetStyle().ItemSpacing.x;
    const float bktW = 148.0f, sevW = 132.0f, togW = 68.0f;
    ImGui::SetNextItemWidth(std::max(140.0f, filterAvail - bktW - sevW - togW - sx * 3.0f));
    ImGui::InputTextWithHint("##search", "Search title, path, SHA-256, module...", searchFilter_, sizeof(searchFilter_));
    ImGui::SameLine();
    static const char* kBuckets[] = { "All Buckets", "Detects", "Anti-Forensics", "Suspicious", "Warnings", "Integrity" };
    ImGui::SetNextItemWidth(bktW);
    ImGui::Combo("##bkt", &bucketFilter_, kBuckets, IM_ARRAYSIZE(kBuckets));
    ImGui::SameLine();
    static const char* kSevs[] = { "All Severity", "Critical", "High", "Medium", "Low", "Info" };
    ImGui::SetNextItemWidth(sevW);
    ImGui::Combo("##sev", &severityFilter_, kSevs, IM_ARRAYSIZE(kSevs));
    ImGui::SameLine();
    widgets::AnimatedThemeToggle("hdr_tog_f", theme_, togW, 30.0f);

    const std::string q = str::ToLowerAscii(searchFilter_);
    const float splitH = std::max(160.0f, ImGui::GetContentRegionAvail().y - 155.0f);
    ImGui::BeginChild("FTableBox", ImVec2(0, splitH), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("FTable", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("ID", ImGuiTableColumnFlags_WidthFixed, 82);
        ImGui::TableSetupColumn("Bucket", ImGuiTableColumnFlags_WidthFixed, 112);
        ImGui::TableSetupColumn("Severity", ImGuiTableColumnFlags_WidthFixed, 86);
        ImGui::TableSetupColumn("Title", ImGuiTableColumnFlags_WidthStretch, 2.3f);
        ImGui::TableSetupColumn("Path / Target", ImGuiTableColumnFlags_WidthStretch, 1.8f);
        ImGui::TableHeadersRow();
        for (int i = 0; i < static_cast<int>(items.size()); ++i) {
            const auto& f = items[i];
            if (bucketFilter_ > 0 && std::string(ToString(f.bucket)) != kBuckets[bucketFilter_]) continue;
            if (severityFilter_ == 1 && f.severity != Severity::Critical) continue;
            if (severityFilter_ == 2 && f.severity != Severity::High) continue;
            if (severityFilter_ == 3 && f.severity != Severity::Medium) continue;
            if (severityFilter_ == 4 && f.severity != Severity::Low) continue;
            if (severityFilter_ == 5 && f.severity != Severity::Info) continue;
            if (!q.empty() && !str::ContainsCaseInsensitive(f.title, q) && !str::ContainsCaseInsensitive(f.path, q) &&
                !str::ContainsCaseInsensitive(f.sha256, q) && !str::ContainsCaseInsensitive(f.module, q)) continue;

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            if (ImGui::Selectable(f.id.c_str(), selectedFinding_ == i, ImGuiSelectableFlags_SpanAllColumns)) selectedFinding_ = i;
            ImGui::TableNextColumn(); ImGui::TextUnformatted(ToString(f.bucket));
            ImGui::TableNextColumn(); ImGui::TextColored(ColorForSeverity(f.severity, p), "%s", ToString(f.severity));
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", f.title.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(p.textMuted, "%s", f.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();

    ImGui::BeginChild("FDetail", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (selectedFinding_ >= 0 && selectedFinding_ < static_cast<int>(items.size())) {
        const auto& f = items[selectedFinding_];
        ImGui::TextColored(ColorForSeverity(f.severity, p), "[%s][%s] %s", ToString(f.bucket), ToString(f.severity), f.title.c_str());
        ImGui::TextWrapped("%s", f.description.c_str());
        if (!f.path.empty()) ImGui::TextColored(p.textMuted, "Path: %s", f.path.c_str());
        if (!f.sha256.empty()) ImGui::TextColored(p.textMuted, "SHA-256: %s  |  Cloud: %s", f.sha256.c_str(), ToString(f.cloudStatus));
        ImGui::Spacing();
        if (!f.sha256.empty()) {
            if (widgets::ActionPillButton("Copy SHA-256", p, false, "Copy file SHA-256 hash to clipboard", 28.0f)) copyToClipboard(f.sha256);
            ImGui::SameLine();
            if (widgets::ActionPillButton("Open VirusTotal", p, true, "Open SHA-256 report on virustotal.com", 28.0f)) openVirusTotal(f.sha256);
            ImGui::SameLine();
        }
        if (!f.path.empty() && f.path.find(":\\") != std::string::npos) {
            if (widgets::ActionPillButton("Open File Location", p, false, "Highlight file in Windows Explorer", 28.0f)) revealInExplorer(f.path);
        }
    } else {
        ImGui::TextColored(p.textMuted, "Select a finding above to view details, copy SHA-256, open VirusTotal, or reveal location.");
    }
    ImGui::EndChild();
}

void RegixApp::renderTimelineView() {
    const Palette& p = theme_.palette();
    std::vector<TimelineEvent> tl;
    { std::lock_guard<std::mutex> lock(dataMutex_); tl = report_.timeline; }

    ImGui::TextColored(p.text, "Run History Timeline (%zu event(s))", tl.size());
    ImGui::SameLine(ImGui::GetContentRegionMax().x - 76.0f);
    widgets::AnimatedThemeToggle("hdr_tog_tl", theme_, 68.0f, 30.0f);

    ImGui::BeginChild("TLBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (tl.empty()) {
        ImGui::TextWrapped("No timestamped execution events collected yet. Run as Administrator to read BAM, Prefetch, and NTFS USN Journal timelines.");
    } else if (ImGui::BeginTable("TLTable", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 148);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 95);
        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 130);
        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch, 2.2f);
        ImGui::TableSetupColumn("Detail", ImGuiTableColumnFlags_WidthStretch, 1.3f);
        ImGui::TableHeadersRow();
        for (const auto& t : tl) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextColored(p.textMuted, "%s", t.timestampIso.c_str());
            ImGui::TableNextColumn(); ImGui::TextUnformatted(t.source.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(ColorForSeverity(t.severity, p), "%s", t.action.c_str());
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", t.target.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(p.textMuted, "%s", t.detail.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void RegixApp::renderModulesView() {
    const Palette& p = theme_.palette();
    std::vector<ModuleResult> mods;
    { std::lock_guard<std::mutex> lock(dataMutex_); mods = report_.modules; }

    ImGui::TextColored(p.text, "Forensic Modules Status");
    ImGui::SameLine(ImGui::GetContentRegionMax().x - 76.0f);
    widgets::AnimatedThemeToggle("hdr_tog_m", theme_, 68.0f, 30.0f);

    ImGui::BeginChild("MBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("MTable", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthStretch, 2.2f);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 118);
        ImGui::TableSetupColumn("Checked", ImGuiTableColumnFlags_WidthFixed, 68);
        ImGui::TableSetupColumn("Skipped", ImGuiTableColumnFlags_WidthFixed, 66);
        ImGui::TableSetupColumn("Denied", ImGuiTableColumnFlags_WidthFixed, 60);
        ImGui::TableSetupColumn("Duration / Detail", ImGuiTableColumnFlags_WidthStretch, 2.5f);
        ImGui::TableHeadersRow();
        for (const auto& m : mods) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", m.moduleName.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(ColorForModuleStatus(m.status, p), "%s", ToString(m.status));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.itemsChecked));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.itemsSkipped));
            ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(m.accessDenied));
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s | %s", str::FormatDurationMs(m.durationMs).c_str(), m.statusDetail.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void RegixApp::renderProcessesView() {
    const Palette& p = theme_.palette();
    if (widgets::ActionPillButton("Refresh Processes", p, false, "Reload running Windows process list", 30.0f)) refreshProcesses();
    ImGui::SameLine();
    ImGui::Checkbox("Auto-detect Emulators", &config_.autoDetectEmulators);
    ImGui::SameLine(ImGui::GetContentRegionMax().x - 76.0f);
    widgets::AnimatedThemeToggle("hdr_tog_p", theme_, 68.0f, 30.0f);

    std::lock_guard<std::mutex> lock(dataMutex_);
    ImGui::BeginChild("PBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    if (ImGui::BeginTable("PTable", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Scan", ImGuiTableColumnFlags_WidthFixed, 54);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 76);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 220);
        ImGui::TableSetupColumn("Executable Path", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < processes_.size(); ++i) {
            const auto& pr = processes_[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            bool sel = selectedProcFlags_[i] != 0;
            if (ImGui::Checkbox(("##pr" + std::to_string(pr.pid)).c_str(), &sel)) selectedProcFlags_[i] = sel ? 1 : 0;
            ImGui::TableNextColumn(); ImGui::Text("%u", pr.pid);
            ImGui::TableNextColumn();
            if (pr.isLikelyEmulator) ImGui::TextColored(p.emerald, "%s [EMU]", pr.name.c_str());
            else ImGui::TextUnformatted(pr.name.c_str());
            ImGui::TableNextColumn(); ImGui::TextColored(p.textMuted, "%s", pr.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void RegixApp::renderSettingsView() {
    const Palette& p = theme_.palette();
    ImGui::TextColored(p.text, "Settings, Theme & VirusTotal Key");
    ImGui::SameLine(ImGui::GetContentRegionMax().x - 76.0f);
    widgets::AnimatedThemeToggle("hdr_tog_s", theme_, 68.0f, 30.0f);

    const float btnW = 104.0f;
    ImGui::BeginChild("SVt", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(p.text, "VirusTotal API Key (Session / RAM-Only)");
    ImGui::TextWrapped("Kept strictly in RAM for this session only. NEVER saved to disk or registry; wiped via SecureZeroMemory on clear or exit.");
    ImGui::Spacing();
    ImGui::Checkbox("Enable VirusTotal Hash Enrichment", &config_.enableVirusTotal);
    ImGui::SetNextItemWidth(std::max(180.0f, ImGui::GetContentRegionAvail().x - btnW - ImGui::GetStyle().ItemSpacing.x));
    ImGui::InputTextWithHint("##vtkey", "Paste VirusTotal API key for this session...", vtKeyInput_, sizeof(vtKeyInput_), ImGuiInputTextFlags_Password);
    ImGui::SameLine();
    if (widgets::ActionPillButton("Clear Key", p, false, "Wipe VirusTotal key from RAM immediately", 30.0f)) {
        SecureZeroMemory(vtKeyInput_, sizeof(vtKeyInput_));
        config_.vtApiKey.clear();
        toastMessage_ = "VT key cleared from RAM";
        toastExpireTime_ = ImGui::GetTime() + 2.5;
    }
    ImGui::EndChild();

    ImGui::BeginChild("SRules", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(p.text, "Custom Rules Engine (JSON / YARA-like)");
    ImGui::SetNextItemWidth(std::max(180.0f, ImGui::GetContentRegionAvail().x - btnW - ImGui::GetStyle().ItemSpacing.x));
    ImGui::InputTextWithHint("##rules", "Optional path to .json / .yar / .yara rules file", rulesPathInput_, sizeof(rulesPathInput_));
    ImGui::SameLine();
    if (widgets::ActionPillButton("Browse...", p, false, "Select custom JSON or YARA-like rules file", 30.0f)) {
        const auto rp = PromptOpenRulesDialog();
        if (!rp.empty()) strncpy_s(rulesPathInput_, str::WideToUtf8(rp).c_str(), _TRUNCATE);
    }
    ImGui::EndChild();

    ImGui::BeginChild("SModules", ImVec2(0, 0), ImGuiChildFlags_Border | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(p.text, "Active Scan Modules (Custom Profile)");
    if (ImGui::BeginTable("SModTbl", 2, ImGuiTableFlags_SizingStretchSame)) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::Checkbox("Anti-VM & Recent Reboot Check", &config_.enableAntiVm);
        ImGui::Checkbox("Hardware DMA, VBS & HVCI", &config_.enableDmaHvci);
        ImGui::Checkbox("API Inline Hooks & Syscalls", &config_.enableApiHooks);
        ImGui::Checkbox("Kernel Drivers & BYOVD", &config_.enableKernelDrivers);
        ImGui::Checkbox("BAM, PCA, Prefetch & Amcache", &config_.enableExecutionLogs);
        ImGui::Checkbox("NTFS USN Journal Audit", &config_.enableUsnJournal);
        ImGui::Checkbox("Event Logs (1102/104/3079/CI)", &config_.enableEventLogAudit);
        ImGui::TableNextColumn();
        ImGui::Checkbox("Stream-Proof & Hidden Overlays", &config_.enableStreamProofOverlays);
        ImGui::Checkbox("Process Memory / VAD / Map", &config_.enableMemoryVad);
        ImGui::Checkbox("System Integrity & ROOT Certs", &config_.enableSystemIntegrity);
        ImGui::Checkbox("Registry Forensics & USBSTOR", &config_.enableRegistryUsb);
        ImGui::Checkbox("Multi-Drive PE, Packer & Macro", &config_.enableStoragePeScan);
        ImGui::Checkbox("Browser History (Opt-In SQLite)", &config_.enableBrowserHistory);
        ImGui::Checkbox("ADB Emulator Check (Opt-In)", &config_.enableAdbEmulatorCheck);
        ImGui::EndTable();
    }
    ImGui::Spacing();
    ImGui::Checkbox("Mask Windows username in exported reports (<USER>)", &config_.maskUsernameInExport);
    ImGui::TextColored(p.textMuted, "System32 recently-modified DLL window (days):");
    ImGui::SetNextItemWidth(std::min(340.0f, ImGui::GetContentRegionAvail().x));
    ImGui::SliderInt("##s32d", &config_.system32ModifiedDays, 1, 30);
    ImGui::EndChild();
}

void RegixApp::renderLogsView() {
    const Palette& p = theme_.palette();
    std::vector<LogEntry> logs;
    { std::lock_guard<std::mutex> lock(dataMutex_); logs = liveLogs_; }

    ImGui::TextColored(p.text, "Live Engine Logs (%zu lines)", logs.size());
    ImGui::SameLine(ImGui::GetContentRegionMax().x - 76.0f);
    widgets::AnimatedThemeToggle("hdr_tog_l", theme_, 68.0f, 30.0f);

    ImGui::BeginChild("LBox", ImVec2(0, 0), ImGuiChildFlags_Border);
    for (const auto& l : logs) {
        const ImVec4 col = (l.level == LogLevel::Error) ? p.coral :
                           (l.level == LogLevel::Warning) ? p.gold : p.textSecondary;
        ImGui::TextColored(col, "[%s][%s] %s", l.timestampIso.c_str(), ToString(l.level), l.message.c_str());
    }
    if (scanning_.load()) ImGui::SetScrollHereY(1.0f);
    ImGui::EndChild();
}

void RegixApp::render() {
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.05f);
    animTime_ += dt;
    tabFade_ = std::min(1.0f, tabFade_ + dt * 5.5f);
    theme_.update(dt);
    theme_.applyImGuiStyle();

    const Palette& p = theme_.palette();
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::Begin("REGIX_BENTO_ROOT", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                 ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);

    const float totalW = ImGui::GetContentRegionAvail().x;
    const float sideW = 196.0f;
    const bool showRightTelemetry = (activeTab_ == Tab::Overview && totalW >= 1120.0f);
    const float rightW = showRightTelemetry ? 276.0f : 0.0f;

    renderSidebar(sideW);
    ImGui::SameLine(0, 12.0f);

    ScanSummary sum;
    bool hasReport = false;
    std::vector<Finding> findings;
    std::vector<ModuleResult> mods;
    {
        std::lock_guard<std::mutex> lock(dataMutex_);
        sum = report_.summary;
        hasReport = !report_.modules.empty();
        findings = liveFindings_;
        mods = report_.modules;
    }

    const float centerW = showRightTelemetry ? (totalW - sideW - rightW - 24.0f) : 0.0f;
    // Note: use ChildRounding on cards inside transparent CenterCanvas
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(2, 2));
    ImGui::BeginChild("CenterCanvas", ImVec2(centerW, 0), ImGuiChildFlags_None);
    // Restore card background & border inside CenterCanvas so sub-view cards render crisply!
    ImGui::PushStyleColor(ImGuiCol_ChildBg, p.card);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 12));
    ImGui::PushStyleVar(ImGuiStyleVar_Alpha, 0.25f + 0.75f * (1.0f - (1.0f - tabFade_) * (1.0f - tabFade_)));
    switch (activeTab_) {
        case Tab::Overview:  renderOverviewBento(sum, hasReport, findings, mods); break;
        case Tab::Findings:  renderFindingsView(); break;
        case Tab::Timeline:  renderTimelineView(); break;
        case Tab::Modules:   renderModulesView(); break;
        case Tab::Processes: renderProcessesView(); break;
        case Tab::Settings:  renderSettingsView(); break;
        case Tab::Logs:      renderLogsView(); break;
    }
    ImGui::PopStyleVar();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    if (showRightTelemetry) {
        ImGui::SameLine(0, 12.0f);
        renderTelemetryPanel(rightW, sum, hasReport, mods);
    }

    // Floating toast notification
    if (!toastMessage_.empty() && ImGui::GetTime() < toastExpireTime_) {
        const ImVec2 tsz = ImGui::CalcTextSize(toastMessage_.c_str());
        const ImVec2 tp(vp->WorkPos.x + vp->WorkSize.x - tsz.x - 48.0f, vp->WorkPos.y + vp->WorkSize.y - 54.0f);
        ImDrawList* fdl = ImGui::GetForegroundDrawList();
        fdl->AddRectFilled(tp, ImVec2(tp.x + tsz.x + 28.0f, tp.y + 36.0f), ToU32(p.darkBtn), 18.0f);
        fdl->AddText(ImVec2(tp.x + 14.0f, tp.y + 10.0f), ToU32(p.darkBtnText), toastMessage_.c_str());
    }

    ImGui::End();
}

} // namespace regix::ui
