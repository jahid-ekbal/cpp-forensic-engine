#pragma once

#include "core/cloud/virustotal_client.hpp"
#include "core/common/types.hpp"
#include "core/rules/rule_engine.hpp"

#include <string>
#include <vector>

namespace regix::scanners {

struct ScanContext {
    const ScanConfig& config;
    const rules::RuleEngine& rules;
    cloud::VirusTotalClient& vtClient;
    const ScanCallbacks& callbacks;
    std::vector<Finding>& findings;
    std::vector<TimelineEvent>& timeline;
    std::uint32_t nextFindingSeq = 1;
    std::uint32_t vtLookupsUsed = 0;

    void emitFinding(Finding f);
    void emitTimeline(TimelineEvent e);
    void log(LogLevel level, const std::string& msg) const;
};

std::vector<ProcessInfo> ListRunningProcesses();
bool IsLikelyEmulatorProcess(const std::string& exeName);
bool IsCurrentProcessAdmin();
std::string GetWindowsVersionString();
std::string GetComputerHostName();
std::uint64_t GetSystemUptimeSeconds();

// Upgraded Core Modules (1-7)
ModuleResult RunAntiVmAndUptimeAudit(ScanContext& ctx);
ModuleResult RunDmaHvciAudit(ScanContext& ctx);
ModuleResult RunApiHookAudit(ScanContext& ctx);
ModuleResult RunKernelDriverAudit(ScanContext& ctx);
ModuleResult RunExecutionArtifactsAudit(ScanContext& ctx); // BAM, PCA Store/Persisted, Prefetch, Amcache, ShimCache, SRUM
ModuleResult RunMemoryVadAudit(ScanContext& ctx);          // Real VirtualQueryEx, unbacked RX/RWX, thread start addresses, PE in memory
ModuleResult RunStoragePeScanAudit(ScanContext& ctx);      // Multi-drive PE, packers, macros, extension mismatch, custom rules, VT

// New D:\pc-check & Benchmark Modules
ModuleResult RunUsnJournalAudit(ScanContext& ctx);         // Native FSCTL_QUERY_USN_JOURNAL + FSCTL_READ_USN_JOURNAL
ModuleResult RunEventLogAudit(ScanContext& ctx);           // 1102, 104, 3079, 7045, 219, 7000, 7001, CodeIntegrity + missing .sys
ModuleResult RunStreamProofOverlayAudit(ScanContext& ctx); // GetWindowDisplayAffinity + TopMost/Layered/Transparent + DXGI/NVIDIA overlay check
ModuleResult RunSystemIntegrityAudit(ScanContext& ctx);    // Non-default ROOT certs, recent System32 DLLs, unsigned loaded DLLs, Defender, startup
ModuleResult RunRegistryUsbAudit(ScanContext& ctx);        // MRU, RunMRU, TypedPaths, RecentDocs, MuiCache, WinRAR, DirectInput, RADAR, USB/Volume
ModuleResult RunBrowserHistoryAudit(ScanContext& ctx);     // Opt-in Chrome/Edge/Brave via bundled native SQLite on temp copy
ModuleResult RunAdbEmulatorAudit(ScanContext& ctx);        // Opt-in ADB check for running Android emulators

} // namespace regix::scanners
