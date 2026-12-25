#include "core/timeline/report_builder.hpp"
#include "core/common/string_util.hpp"
#include "core/scanners/scanners.hpp"

#include <algorithm>
#include <sstream>

namespace regix::report {

void FinalizeReport(ScanReport& report, const ScanConfig& config, std::uint64_t totalDurationMs, bool cancelled) {
    (void)config;
    auto& sum = report.summary;
    sum = ScanSummary{};
    sum.totalDurationMs = totalDurationMs;
    sum.wasCancelled = cancelled;
    sum.generatedAtIso = str::NowIso8601();
    sum.hostName = scanners::GetComputerHostName();
    sum.osVersion = scanners::GetWindowsVersionString();
    sum.windowsUser = str::CurrentWindowsUsername();
    sum.isAdmin = scanners::IsCurrentProcessAdmin();
    sum.uptimeSeconds = scanners::GetSystemUptimeSeconds();
    sum.recentReboot = (sum.uptimeSeconds < 3600ULL);

    for (const auto& m : report.modules) {
        sum.totalItemsChecked += m.itemsChecked;
        sum.totalSkipped += m.itemsSkipped;
        sum.totalAccessDenied += m.accessDenied;
    }

    int risk = 0;
    int cleaning = 0;

    for (const auto& f : report.findings) {
        switch (f.bucket) {
            case Bucket::Detects: sum.detectsCount++; break;
            case Bucket::AntiForensics: sum.antiForensicsCount++; break;
            case Bucket::Suspicious: sum.suspiciousCount++; break;
            case Bucket::Warnings: sum.warningsCount++; break;
            case Bucket::Integrity: sum.integrityCount++; break;
        }
        switch (f.severity) {
            case Severity::Critical: sum.criticalCount++; risk += 35; break;
            case Severity::High: sum.highCount++; risk += 18; break;
            case Severity::Medium: sum.mediumCount++; risk += 8; break;
            case Severity::Low: sum.lowCount++; risk += 3; break;
            case Severity::Info: sum.infoCount++; break;
        }

        if (f.bucket == Bucket::AntiForensics) {
            cleaning += (f.severity == Severity::Critical) ? 30 : (f.severity == Severity::High ? 20 : 10);
        }
        if (str::ContainsCaseInsensitive(f.title, "Recent System Reboot")) {
            cleaning += 15;
        }
        if (str::ContainsCaseInsensitive(f.title, "Prefetch Folder Nearly Empty")) {
            cleaning += 25;
        }
        if (str::ContainsCaseInsensitive(f.title, "ActivitiesCache")) {
            cleaning += 12;
        }
    }

    sum.riskScore = (std::min)(100, risk);
    sum.cleaningScore = (std::min)(100, cleaning);

    if (sum.detectsCount > 0 && (sum.criticalCount > 0 || sum.highCount > 0)) {
        sum.verdict = Verdict::Cheating;
    } else if (sum.cleaningScore >= 50 || sum.riskScore >= 40 || sum.antiForensicsCount >= 2) {
        sum.verdict = Verdict::Suspicious;
    } else if (sum.suspiciousCount > 0 || sum.highCount > 0) {
        sum.verdict = Verdict::Suspicious;
    } else {
        sum.verdict = Verdict::Legit;
    }

    // Sort timeline newest-first (fallback to ISO string comparison when epoch is 0)
    std::sort(report.timeline.begin(), report.timeline.end(), [](const TimelineEvent& a, const TimelineEvent& b) {
        if (a.timestampEpoch != 0 && b.timestampEpoch != 0) {
            return a.timestampEpoch > b.timestampEpoch;
        }
        return a.timestampIso > b.timestampIso;
    });
    if (report.timeline.size() > 300) {
        report.timeline.resize(300);
    }

    // Automated plain-language summary narrative (Ocean-style summary opinion)
    std::ostringstream os;
    os << "Verdict: " << ToString(sum.verdict)
       << " | Risk Score: " << sum.riskScore << "/100"
       << " | Cleaning Score: " << sum.cleaningScore << "/100. ";
    if (sum.wasCancelled) {
        os << "Note: scan was cancelled before completing all modules. ";
    }
    if (sum.detectsCount > 0) {
        os << sum.detectsCount << " high-confidence detection(s) require immediate manual review. ";
    }
    if (sum.antiForensicsCount > 0) {
        os << sum.antiForensicsCount << " anti-forensic indicator(s) suggest possible trace/log cleaning or deleted artifacts. ";
    }
    if (sum.recentReboot) {
        os << "System was rebooted recently (" << str::FormatUptime(sum.uptimeSeconds) << " uptime). ";
    }
    if (sum.detectsCount == 0 && sum.antiForensicsCount == 0 && sum.suspiciousCount == 0) {
        os << "No strong cheating, injection, or anti-forensic indicators were detected in the scanned modules.";
    } else {
        os << "Cross-check flagged paths, VirusTotal hashes, and timestamps before taking any administrative action.";
    }
    if (sum.totalAccessDenied > 0) {
        os << " (" << sum.totalAccessDenied << " item(s) could not be accessed due to OS/PPL restrictions.)";
    }
    sum.narrative = os.str();
}

} // namespace regix::report
