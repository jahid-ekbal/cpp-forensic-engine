#pragma once

#include "core/common/raii.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace regix {

enum class Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

enum class Bucket {
    Integrity = 0,
    Warnings = 1,
    Suspicious = 2,
    AntiForensics = 3,
    Detects = 4
};

enum class Verdict {
    Legit = 0,
    Suspicious = 1,
    Cheating = 2
};

enum class ModuleStatus {
    Ok = 0,
    Skipped = 1,
    AccessDenied = 2,
    Error = 3,
    Unavailable = 4,
    Cancelled = 5
};

enum class CloudStatus {
    NotChecked = 0,
    SkippedNoKey = 1,
    Malicious = 2,
    Clean = 3,
    Unknown404 = 4,
    RateLimited429 = 5,
    InvalidKey401 = 6,
    OfflineError = 7
};

enum class ScanProfile {
    Quick = 0,
    Full = 1,
    Custom = 2
};

enum class LogLevel {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3
};

struct Finding {
    std::string id;
    std::string module;
    Bucket bucket = Bucket::Integrity;
    Severity severity = Severity::Info;
    int confidence = 0; // 0..100
    std::string title;
    std::string description;
    std::string path;
    std::string sha256;
    std::string timestampIso;
    std::int64_t timestampEpoch = 0;
    CloudStatus cloudStatus = CloudStatus::NotChecked;
    int cloudMalicious = 0;
    int cloudTotal = 0;
    std::map<std::string, std::string> evidence;
    std::string recommendation;
};

struct TimelineEvent {
    std::string timestampIso;
    std::int64_t timestampEpoch = 0;
    std::string source;
    std::string action;
    std::string target;
    std::string detail;
    Severity severity = Severity::Info;
};

struct ModuleResult {
    std::string moduleId;
    std::string moduleName;
    ModuleStatus status = ModuleStatus::Ok;
    std::string statusDetail;
    std::uint64_t itemsChecked = 0;
    std::uint64_t itemsSkipped = 0;
    std::uint64_t accessDenied = 0;
    std::uint64_t durationMs = 0;
};

struct ProcessInfo {
    std::uint32_t pid = 0;
    std::string name;
    std::string path;
    bool isLikelyEmulator = false;
};

struct ScanConfig {
    ScanProfile profile = ScanProfile::Full;

    // Core upgraded modules (1-7)
    bool enableAntiVm = true;
    bool enableDmaHvci = true;
    bool enableApiHooks = true;
    bool enableKernelDrivers = true;
    bool enableExecutionLogs = true; // BAM, PCA, Prefetch, Amcache, ShimCache, SRUM
    bool enableMemoryVad = true;     // Real VirtualQueryEx + NtQueryInformationThread + Manual Map
    bool enableStoragePeScan = true; // Multi-drive PE, packer, macro, extension mismatch

    // New D:\pc-check & benchmark modules
    bool enableUsnJournal = true;
    bool enableEventLogAudit = true;     // 1102, 104, 3079, 7045, 219, 7000, 7001, CodeIntegrity
    bool enableStreamProofOverlays = true;
    bool enableSystemIntegrity = true;   // ROOT certs, System32 recent DLLs, unsigned loaded DLLs, Defender, startup
    bool enableRegistryUsb = true;       // MRU, RunMRU, TypedPaths, RecentDocs, MuiCache, WinRAR, DirectInput, USB
    bool enableBrowserHistory = false;   // Opt-in privacy toggle (native SQLite on temp copy)
    bool enableAdbEmulatorCheck = false; // Opt-in ADB check for running Android emulators
    bool enableVirusTotal = true;        // Only queries if vtApiKey is non-empty

    // Targeting & tuning
    bool autoDetectEmulators = true;
    std::vector<std::uint32_t> targetPids;
    std::uint64_t minPeSizeBytes = 4 * 1024;
    std::uint64_t maxPeSizeBytes = 50ULL * 1024 * 1024;
    int system32ModifiedDays = 7;
    std::uint32_t maxUsnRecords = 4000;
    std::uint32_t maxVtLookups = 20;
    std::string customRulesPath;

    // Privacy
    bool maskUsernameInExport = false;

    // Session / RAM-only API key (never persisted to disk/registry)
    SecureString vtApiKey;

    void applyProfile(ScanProfile p) {
        profile = p;
        if (p == ScanProfile::Quick) {
            enableAntiVm = true;
            enableDmaHvci = true;
            enableApiHooks = true;
            enableKernelDrivers = true;
            enableExecutionLogs = true;
            enableMemoryVad = true;
            enableStoragePeScan = false;
            enableUsnJournal = true;
            enableEventLogAudit = true;
            enableStreamProofOverlays = true;
            enableSystemIntegrity = true;
            enableRegistryUsb = true;
            enableBrowserHistory = false;
            enableAdbEmulatorCheck = false;
        } else if (p == ScanProfile::Full) {
            enableAntiVm = true;
            enableDmaHvci = true;
            enableApiHooks = true;
            enableKernelDrivers = true;
            enableExecutionLogs = true;
            enableMemoryVad = true;
            enableStoragePeScan = true;
            enableUsnJournal = true;
            enableEventLogAudit = true;
            enableStreamProofOverlays = true;
            enableSystemIntegrity = true;
            enableRegistryUsb = true;
            // Privacy-sensitive / external modules remain opt-in
        }
    }
};

struct ScanSummary {
    Verdict verdict = Verdict::Legit;
    int riskScore = 0;      // 0..100
    int cleaningScore = 0;  // 0..100 (likelihood PC was cleaned prior to scan)

    int detectsCount = 0;
    int antiForensicsCount = 0;
    int suspiciousCount = 0;
    int warningsCount = 0;
    int integrityCount = 0;

    int criticalCount = 0;
    int highCount = 0;
    int mediumCount = 0;
    int lowCount = 0;
    int infoCount = 0;

    std::uint64_t uptimeSeconds = 0;
    bool recentReboot = false; // < 60 minutes
    std::uint64_t totalDurationMs = 0;
    std::uint64_t totalItemsChecked = 0;
    std::uint64_t totalSkipped = 0;
    std::uint64_t totalAccessDenied = 0;

    std::string generatedAtIso;
    std::string hostName;
    std::string osVersion;
    std::string windowsUser;
    bool isAdmin = false;
    bool wasCancelled = false;
    std::string narrative;
};

struct LogEntry {
    std::string timestampIso;
    LogLevel level = LogLevel::Info;
    std::string message;
};

struct ScanReport {
    ScanSummary summary;
    std::vector<ModuleResult> modules;
    std::vector<Finding> findings;
    std::vector<TimelineEvent> timeline;
    std::vector<LogEntry> logs;
};

struct ScanCallbacks {
    std::function<void(float progress01, const std::string& moduleName, const std::string& status)> onProgress;
    std::function<void(LogLevel level, const std::string& message)> onLog;
    std::function<void(const Finding& finding)> onFinding;
    std::atomic<bool>* cancelToken = nullptr;

    [[nodiscard]] bool isCancelled() const noexcept {
        return cancelToken != nullptr && cancelToken->load(std::memory_order_relaxed);
    }
};

inline const char* ToString(Severity s) noexcept {
    switch (s) {
        case Severity::Info: return "INFO";
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    return "UNKNOWN";
}

inline const char* ToString(Bucket b) noexcept {
    switch (b) {
        case Bucket::Integrity: return "Integrity";
        case Bucket::Warnings: return "Warnings";
        case Bucket::Suspicious: return "Suspicious";
        case Bucket::AntiForensics: return "Anti-Forensics";
        case Bucket::Detects: return "Detects";
    }
    return "Integrity";
}

inline const char* ToString(Verdict v) noexcept {
    switch (v) {
        case Verdict::Legit: return "LEGIT";
        case Verdict::Suspicious: return "SUSPICIOUS";
        case Verdict::Cheating: return "CHEATING";
    }
    return "UNKNOWN";
}

inline const char* ToString(ModuleStatus s) noexcept {
    switch (s) {
        case ModuleStatus::Ok: return "OK";
        case ModuleStatus::Skipped: return "SKIPPED";
        case ModuleStatus::AccessDenied: return "ACCESS_DENIED";
        case ModuleStatus::Error: return "ERROR";
        case ModuleStatus::Unavailable: return "UNAVAILABLE";
        case ModuleStatus::Cancelled: return "CANCELLED";
    }
    return "UNKNOWN";
}

inline const char* ToString(CloudStatus s) noexcept {
    switch (s) {
        case CloudStatus::NotChecked: return "NOT_CHECKED";
        case CloudStatus::SkippedNoKey: return "SKIPPED_NO_KEY";
        case CloudStatus::Malicious: return "MALICIOUS";
        case CloudStatus::Clean: return "CLEAN";
        case CloudStatus::Unknown404: return "UNKNOWN_404";
        case CloudStatus::RateLimited429: return "RATE_LIMITED_429";
        case CloudStatus::InvalidKey401: return "INVALID_KEY_401";
        case CloudStatus::OfflineError: return "OFFLINE_ERROR";
    }
    return "UNKNOWN";
}

inline const char* ToString(LogLevel l) noexcept {
    switch (l) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warning: return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";
}

} // namespace regix
