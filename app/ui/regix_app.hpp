#pragma once

#include "app/ui/theme.hpp"
#include "core/common/types.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace regix::ui {

class RegixApp {
public:
    RegixApp();
    ~RegixApp();

    RegixApp(const RegixApp&) = delete;
    RegixApp& operator=(const RegixApp&) = delete;

    void setFonts(ImFont* body, ImFont* bold, ImFont* title);
    void setAssets(ImTextureID iconTex, ImTextureID telemetryTex);
    void render();

    // Helpers for keyboard shortcuts / automated screenshot verification
    void selectTab(int index);
    void setDarkMode(bool dark, bool instant = false);
    void loadReport(ScanReport report);
    void selectFinding(int index);
    [[nodiscard]] ImVec4 currentClearColor() const;

private:
    void startScan(ScanProfile profile);
    void stopScan();
    void refreshProcesses();
    void copyToClipboard(const std::string& text);
    void openVirusTotal(const std::string& sha256);
    void revealInExplorer(const std::string& utf8Path);
    void exportReport(int formatIndex);

    void renderSidebar(float width);
    void renderOverviewBento(const ScanSummary& sum, bool hasReport, const std::vector<Finding>& findings, const std::vector<ModuleResult>& mods);
    void renderTelemetryPanel(float width, const ScanSummary& sum, bool hasReport, const std::vector<ModuleResult>& mods);
    void renderFindingsView();
    void renderTimelineView();
    void renderModulesView();
    void renderProcessesView();
    void renderSettingsView();
    void renderLogsView();

    enum class Tab {
        Overview = 0,
        Findings,
        Timeline,
        Modules,
        Processes,
        Settings,
        Logs
    };

    ThemeController theme_;
    ImFont* fontBody_ = nullptr;
    ImFont* fontBold_ = nullptr;
    ImFont* fontTitle_ = nullptr;
    ImTextureID iconTex_ = 0;
    ImTextureID telemetryTex_ = 0;
    float tabFade_ = 1.0f;

    Tab activeTab_ = Tab::Overview;
    ScanConfig config_;
    char vtKeyInput_[256]{};
    char searchFilter_[256]{};
    char rulesPathInput_[512]{};
    int bucketFilter_ = 0;
    int severityFilter_ = 0;
    int selectedFinding_ = -1;
    float animTime_ = 0.0f;

    std::atomic<bool> scanning_{ false };
    std::atomic<bool> cancelRequested_{ false };
    std::atomic<float> progress_{ 0.0f };
    std::jthread worker_;

    mutable std::mutex dataMutex_;
    std::string currentModule_ = "Idle";
    std::string currentStatus_ = "Ready";
    std::string toastMessage_;
    double toastExpireTime_ = 0.0;
    ScanReport report_;
    std::vector<Finding> liveFindings_;
    std::vector<LogEntry> liveLogs_;
    std::vector<ProcessInfo> processes_;
    std::vector<std::uint8_t> selectedProcFlags_;
};

} // namespace regix::ui
