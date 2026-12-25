#pragma once

#include "core/common/types.hpp"

#include <windows.h>

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace regix::ui {

class DashboardApp {
public:
    DashboardApp();
    ~DashboardApp();

    DashboardApp(const DashboardApp&) = delete;
    DashboardApp& operator=(const DashboardApp&) = delete;

    void applyTheme();
    void render();

    // Navigation & report-loading helpers (used by keyboard shortcuts / testing)
    void selectTab(int index);
    void loadReport(ScanReport report);
    void selectFinding(int index);

private:
    void startScan();
    void stopScan();
    void refreshProcesses();
    void copyToClipboard(const std::string& text);
    void openVirusTotal(const std::string& sha256);
    void revealInExplorer(const std::string& utf8Path);
    void exportReport(int formatIndex); // 0=HTML, 1=JSON, 2=CSV, 3=TXT

    void renderSidebar();
    void renderOverviewTab();
    void renderFindingsTab();
    void renderTimelineTab();
    void renderModulesTab();
    void renderProcessesTab();
    void renderSettingsTab();
    void renderLogsTab();

    enum class Tab {
        Overview = 0,
        Findings,
        Timeline,
        Modules,
        Processes,
        Settings,
        Logs
    };

    Tab activeTab_ = Tab::Overview;
    ScanConfig config_;
    char vtKeyInput_[256]{};
    char searchFilter_[256]{};
    char rulesPathInput_[512]{};
    int bucketFilter_ = 0;   // 0 = All
    int severityFilter_ = 0; // 0 = All
    int selectedFinding_ = -1;

    std::atomic<bool> scanning_{ false };
    std::atomic<bool> cancelRequested_{ false };
    std::atomic<float> progress_{ 0.0f };
    std::jthread worker_;

    mutable std::mutex dataMutex_;
    std::string currentModule_ = "Idle";
    std::string currentStatus_ = "Ready to scan";
    std::string toastMessage_;
    double toastExpireTime_ = 0.0;
    ScanReport report_;
    std::vector<Finding> liveFindings_;
    std::vector<LogEntry> liveLogs_;
    std::vector<ProcessInfo> processes_;
    std::vector<std::uint8_t> selectedProcFlags_;
};

} // namespace regix::ui
