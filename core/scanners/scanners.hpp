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

// Core & Advanced Anti-Cheat Modules
ModuleResult RunAntiVmAndUptimeAudit(ScanContext& ctx);
ModuleResult RunDmaHvciAudit(ScanContext& ctx);
ModuleResult RunApiHookAudit(ScanContext& ctx);          // 28+ syscalls + disk stub diff + IAT/DRx/PEB debug + instrumentation
ModuleResult RunKernelDriverAudit(ScanContext& ctx);     // Dynamic EnumDeviceDrivers + 30+ LOLDrivers + Hidden service cross-check + DSE/blocklist
ModuleResult RunExecutionArtifactsAudit(ScanContext& ctx); // BAM/FILETIME, PCA, Prefetch, Amcache, ShimCache, SRUM, Service-tampering (BAM/SysMain/EventLog/DPS)
ModuleResult RunMemoryVadAudit(ScanContext& ctx);        // VirtualQueryEx + Module Stomping (.text diff) + PEB unlink + Cross-process VM handles + Thread start + Shellcode scan
ModuleResult RunStoragePeScanAudit(ScanContext& ctx);    // Multi-drive PE, packer, macro, extension mismatch, ADS hidden streams, custom rules, VT

// D:\pc-check & Advanced Forensic Modules
ModuleResult RunUsnJournalAudit(ScanContext& ctx);         // Native FSCTL_QUERY_USN_JOURNAL + FSCTL_READ_USN_JOURNAL
ModuleResult RunEventLogAudit(ScanContext& ctx);           // 1102, 104, 1100, 3079, 7045/219/7000/7001, CodeIntegrity, PowerShell 4104 bypass commands
ModuleResult RunStreamProofOverlayAudit(ScanContext& ctx); // WDA_EXCLUDEFROMCAPTURE + DWMWA_CLOAKED + TopMost/Layered/NoActivate + game window overlap + DXGI/NV overlay hijack
ModuleResult RunSystemIntegrityAudit(ScanContext& ctx);    // ROOT certs, catalog-verified System32 DLLs, unusual running procs, startup, Defender
ModuleResult RunRegistryUsbAudit(ScanContext& ctx);        // MRU, RunMRU, TypedPaths, RecentDocs, MuiCache, WinRAR, DirectInput, RADAR, Recycle Bin $I*, USBSTOR
ModuleResult RunBrowserHistoryAudit(ScanContext& ctx);     // Opt-in Chrome/Edge/Brave via bundled native SQLite on temp copy
ModuleResult RunAdbEmulatorAudit(ScanContext& ctx);        // Opt-in ADB check for running Android emulators

} // namespace regix::scanners
