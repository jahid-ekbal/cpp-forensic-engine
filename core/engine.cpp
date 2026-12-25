#include "core/engine.hpp"
#include "core/cloud/virustotal_client.hpp"
#include "core/common/string_util.hpp"
#include "core/rules/rule_engine.hpp"
#include "core/scanners/scanners.hpp"
#include "core/timeline/report_builder.hpp"

#include <chrono>
#include <filesystem>
#include <functional>
#include <vector>

namespace regix {

ScanReport ForensicEngine::run(const ScanConfig& config, const ScanCallbacks& callbacks) {
    const auto tStart = std::chrono::steady_clock::now();
    ScanReport outReport{};

    rules::RuleEngine ruleEngine;
    if (!config.customRulesPath.empty()) {
        std::string err;
        const std::wstring wpath = str::Utf8ToWide(config.customRulesPath);
        const auto ext = str::ToLowerWide(std::filesystem::path(wpath).extension().wstring());
        const bool ok = (ext == L".yar" || ext == L".yara")
                            ? ruleEngine.loadFromYaraLikeFile(wpath, &err)
                            : ruleEngine.loadFromJsonFile(wpath, &err);
        if (callbacks.onLog) {
            if (ok) callbacks.onLog(LogLevel::Info, "Loaded custom rules from: " + config.customRulesPath);
            else callbacks.onLog(LogLevel::Warning, "Custom rules load failed: " + err);
        }
    }

    cloud::VirusTotalClient vtClient;
    if (config.enableVirusTotal && !config.vtApiKey.empty()) {
        vtClient.setSessionApiKey(config.vtApiKey);
    }

    scanners::ScanContext ctx{ config, ruleEngine, vtClient, callbacks, outReport.findings, outReport.timeline };

    struct Step {
        bool enabled;
        std::string label;
        std::function<ModuleResult(scanners::ScanContext&)> fn;
    };

    const std::vector<Step> steps = {
        { config.enableAntiVm, "Environment, Anti-VM & Uptime Check", scanners::RunAntiVmAndUptimeAudit },
        { config.enableDmaHvci, "Hardware DMA, VBS & HVCI Security", scanners::RunDmaHvciAudit },
        { config.enableApiHooks, "API Inline Hooks & Syscall Stubs", scanners::RunApiHookAudit },
        { config.enableKernelDrivers, "Kernel Drivers & BYOVD Verification", scanners::RunKernelDriverAudit },
        { config.enableExecutionLogs, "Execution History (BAM/PCA/Prefetch/Amcache)", scanners::RunExecutionArtifactsAudit },
        { config.enableUsnJournal, "NTFS USN Journal Tampering & History", scanners::RunUsnJournalAudit },
        { config.enableEventLogAudit, "Event Logs (1102/104/3079/7045/CI)", scanners::RunEventLogAudit },
        { config.enableStreamProofOverlays, "Stream-Proof & Hidden Overlays", scanners::RunStreamProofOverlayAudit },
        { config.enableMemoryVad, "Process Memory, VAD & Manual-Map", scanners::RunMemoryVadAudit },
        { config.enableSystemIntegrity, "System Integrity, Certs & Startup", scanners::RunSystemIntegrityAudit },
        { config.enableRegistryUsb, "Registry Forensics & USB History", scanners::RunRegistryUsbAudit },
        { config.enableStoragePeScan, "Multi-Drive PE, Packer, Macro & VT", scanners::RunStoragePeScanAudit },
        { config.enableBrowserHistory, "Browser History & Web Panels (Opt-In)", scanners::RunBrowserHistoryAudit },
        { config.enableAdbEmulatorCheck, "ADB Android Emulator Check (Opt-In)", scanners::RunAdbEmulatorAudit }
    };

    const std::size_t totalSteps = steps.size();
    for (std::size_t i = 0; i < totalSteps; ++i) {
        if (callbacks.isCancelled()) {
            ctx.log(LogLevel::Warning, "Scan cancelled by user.");
            break;
        }
        const auto& step = steps[i];
        const float progress = static_cast<float>(i) / static_cast<float>(totalSteps);
        if (!step.enabled) {
            ModuleResult skipped{};
            skipped.moduleId = step.label;
            skipped.moduleName = step.label;
            skipped.status = ModuleStatus::Skipped;
            skipped.statusDetail = "Disabled by profile/user selection";
            outReport.modules.push_back(std::move(skipped));
            continue;
        }
        if (callbacks.onProgress) {
            callbacks.onProgress(progress, step.label, "Running...");
        }
        ctx.log(LogLevel::Info, "[+] Running: " + step.label);
        ModuleResult res = step.fn(ctx);
        ctx.log(LogLevel::Info, "    -> " + std::string(ToString(res.status)) + " | " + res.statusDetail +
                                    " (" + str::FormatDurationMs(res.durationMs) + ")");
        outReport.modules.push_back(std::move(res));
    }

    // Ensure session VT key copy inside client is zeroed immediately after scan completes
    vtClient.clearSessionApiKey();

    const bool cancelled = callbacks.isCancelled();
    const auto totalMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tStart).count());
    report::FinalizeReport(outReport, config, totalMs, cancelled);

    if (callbacks.onProgress) {
        callbacks.onProgress(1.0f, "Complete", cancelled ? "Scan Cancelled" : "Scan Complete");
    }
    return outReport;
}

} // namespace regix
