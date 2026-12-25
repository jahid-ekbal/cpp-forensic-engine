#include "core/scanners/scanners.hpp"
#include "core/common/raii.hpp"
#include "core/common/signature.hpp"
#include "core/common/string_util.hpp"

#include <windows.h>
#include <winioctl.h>
#include <winevt.h>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <vector>

namespace fs = std::filesystem;

namespace regix::scanners {

namespace {

bool IsArchiveOrUsbPath(std::wstring_view path) {
    const std::wstring lower = str::ToLowerWide(path);
    if (lower.rfind(L"\\\\", 0) == 0 && lower.rfind(L"\\\\?\\", 0) != 0) return true; // network share UNC
    if (lower.find(L"\\rar$") != std::wstring::npos ||
        lower.find(L"\\wztemp") != std::wstring::npos ||
        lower.find(L"\\7zo") != std::wstring::npos ||
        lower.find(L".rar\\") != std::wstring::npos ||
        lower.find(L".zip\\") != std::wstring::npos) {
        return true;
    }
    if (lower.size() >= 3 && lower[1] == L':' && lower[2] == L'\\') {
        const wchar_t root[4] = { lower[0], L':', L'\\', L'\0' };
        if (GetDriveTypeW(root) == DRIVE_REMOVABLE) return true;
    }
    return false;
}

std::string ExtractXmlField(const std::wstring& xml, const std::wstring& tag) {
    const std::wstring open = L"<" + tag;
    const auto p1 = xml.find(open);
    if (p1 == std::wstring::npos) return {};
    const auto gt = xml.find(L'>', p1);
    if (gt == std::wstring::npos) return {};
    const std::wstring close = L"</" + tag + L">";
    const auto p2 = xml.find(close, gt + 1);
    if (p2 == std::wstring::npos) return {};
    return str::WideToUtf8(xml.substr(gt + 1, p2 - (gt + 1)));
}

std::string ExtractXmlEventId(const std::wstring& xml) {
    return ExtractXmlField(xml, L"EventID");
}

std::string ExtractXmlTimeCreated(const std::wstring& xml) {
    const auto pos = xml.find(L"SystemTime='");
    if (pos == std::wstring::npos) return {};
    const auto start = pos + 12;
    const auto end = xml.find(L'\'', start);
    if (end == std::wstring::npos) return {};
    std::string iso = str::WideToUtf8(xml.substr(start, end - start));
    if (iso.size() >= 19) {
        iso = iso.substr(0, 10) + " " + iso.substr(11, 8);
    }
    return iso;
}

std::string RenderEventXml(EVT_HANDLE hEvent) {
    DWORD needed = 0;
    DWORD propCount = 0;
    EvtRender(nullptr, hEvent, EvtRenderEventXml, 0, nullptr, &needed, &propCount);
    if (needed == 0 || needed > 256 * 1024) return {};
    std::vector<wchar_t> buf(needed / sizeof(wchar_t) + 2, L'\0');
    if (!EvtRender(nullptr, hEvent, EvtRenderEventXml, needed, buf.data(), &needed, &propCount)) {
        return {};
    }
    return str::WideToUtf8(buf.data());
}

std::wstring RenderEventXmlW(EVT_HANDLE hEvent) {
    DWORD needed = 0;
    DWORD propCount = 0;
    EvtRender(nullptr, hEvent, EvtRenderEventXml, 0, nullptr, &needed, &propCount);
    if (needed == 0 || needed > 256 * 1024) return {};
    std::vector<wchar_t> buf(needed / sizeof(wchar_t) + 2, L'\0');
    if (!EvtRender(nullptr, hEvent, EvtRenderEventXml, needed, buf.data(), &needed, &propCount)) {
        return {};
    }
    return std::wstring(buf.data());
}

} // namespace

// ============================================================================
// 5. Execution Artifacts Audit (BAM + FILETIME, PCA, Prefetch, Amcache, ShimCache, ActivitiesCache)
// ============================================================================
ModuleResult RunExecutionArtifactsAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "execution_logs";
    mr.moduleName = "Execution History (BAM, PCA, Prefetch, Amcache, ShimCache)";

    // 1. BAM (Background Activity Moderator) with exact FILETIME timestamps
    {
        ScopedRegKey bamRoot;
        const LSTATUS st = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
            0, KEY_READ | KEY_WOW64_64KEY, bamRoot.put());
        if (st == ERROR_ACCESS_DENIED) {
            mr.accessDenied++;
        } else if (st == ERROR_SUCCESS) {
            wchar_t sidBuf[256]{};
            for (DWORD i = 0;; ++i) {
                DWORD sidLen = static_cast<DWORD>(std::size(sidBuf));
                if (RegEnumKeyExW(bamRoot.get(), i, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                ScopedRegKey sidKey;
                if (RegOpenKeyExW(bamRoot.get(), sidBuf, 0, KEY_READ | KEY_WOW64_64KEY, sidKey.put()) != ERROR_SUCCESS) continue;

                wchar_t valName[2048]{};
                BYTE valData[64]{};
                for (DWORD v = 0;; ++v) {
                    DWORD vLen = static_cast<DWORD>(std::size(valName));
                    DWORD dLen = sizeof(valData);
                    DWORD type = 0;
                    if (RegEnumValueW(sidKey.get(), v, valName, &vLen, nullptr, &type, valData, &dLen) != ERROR_SUCCESS) break;
                    if (type != REG_BINARY || dLen < sizeof(FILETIME)) continue;
                    mr.itemsChecked++;

                    const std::wstring normPath = str::NormalizeWindowsPath(std::wstring_view(valName, vLen));
                    const std::string pathUtf8 = str::WideToUtf8(normPath);

                    FILETIME ft{};
                    std::memcpy(&ft, valData, sizeof(FILETIME));
                    const std::string tsIso = str::FileTimeToIso8601(ft);
                    const std::int64_t tsEpoch = str::FileTimeToEpochSeconds(ft);

                    const std::wstring fileNameW = fs::path(normPath).filename().wstring();
                    const std::string fileNameUtf8 = str::WideToUtf8(fileNameW);

                    // Skip known legitimate Windows binaries
                    if (sig::IsKnownLegitWindowsBinary(normPath)) {
                        ctx.emitTimeline({ tsIso, tsEpoch, "BAM", "Executed", pathUtf8, "System binary", Severity::Info });
                        continue;
                    }

                    std::error_code ec;
                    const bool existsNow = fs::exists(fs::path(normPath), ec);
                    const bool fromArchiveOrUsb = IsArchiveOrUsbPath(normPath);
                    const auto matches = ctx.rules.matchText(fileNameUtf8);

                    if (!matches.empty()) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = !existsNow ? Bucket::AntiForensics : matches.front().rule->bucket;
                        f.severity = !existsNow ? Severity::High : matches.front().rule->severity;
                        f.confidence = !existsNow ? 85 : 70;
                        f.title = (!existsNow ? "Executed & Deleted (BAM): " : "Suspicious BAM Execution: ") + fileNameUtf8;
                        f.description = "Matched rule: " + matches.front().matchedDetail +
                                        (existsNow ? ". File still exists on disk." : ". Executable is no longer present on disk.");
                        f.path = pathUtf8;
                        f.timestampIso = tsIso;
                        f.timestampEpoch = tsEpoch;
                        f.evidence["source"] = "BAM";
                        f.evidence["exists_on_disk"] = existsNow ? "true" : "false";
                        ctx.emitFinding(std::move(f));
                        ctx.emitTimeline({ tsIso, tsEpoch, "BAM", !existsNow ? "Executed+Deleted" : "Executed", pathUtf8, matches.front().matchedDetail, f.severity });
                    } else if (fromArchiveOrUsb) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = Bucket::AntiForensics;
                        f.severity = Severity::Medium;
                        f.confidence = 70;
                        f.title = "Executed From Archive / USB / Network Share: " + fileNameUtf8;
                        f.description = "BAM recorded execution from a temporary archive folder, removable drive, or UNC share.";
                        f.path = pathUtf8;
                        f.timestampIso = tsIso;
                        f.timestampEpoch = tsEpoch;
                        ctx.emitFinding(std::move(f));
                        ctx.emitTimeline({ tsIso, tsEpoch, "BAM", "Executed(External)", pathUtf8, "USB/Archive/UNC", Severity::Medium });
                    } else if (!existsNow && sig::IsInUnusualExecutionPath(normPath)) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = Bucket::AntiForensics;
                        f.severity = Severity::Medium;
                        f.confidence = 65;
                        f.title = "Executed Then Deleted From Temp/Downloads: " + fileNameUtf8;
                        f.description = "Program ran from a temporary/writable folder and was later removed.";
                        f.path = pathUtf8;
                        f.timestampIso = tsIso;
                        f.timestampEpoch = tsEpoch;
                        ctx.emitFinding(std::move(f));
                        ctx.emitTimeline({ tsIso, tsEpoch, "BAM", "Executed+Deleted", pathUtf8, "Unusual path", Severity::Medium });
                    } else {
                        ctx.emitTimeline({ tsIso, tsEpoch, "BAM", "Executed", pathUtf8, existsNow ? "Present" : "Missing", Severity::Info });
                    }
                }
            }
        }
    }

    // 2. PCA Compatibility Assistant Store & Persisted (HKCU)
    auto scanPcaKey = [&](const wchar_t* subKey, const char* src) {
        ScopedRegKey key;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_READ, key.put()) != ERROR_SUCCESS) return;
        wchar_t valName[2048]{};
        for (DWORD i = 0;; ++i) {
            DWORD vLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            if (RegEnumValueW(key.get(), i, valName, &vLen, nullptr, &type, nullptr, nullptr) != ERROR_SUCCESS) break;
            mr.itemsChecked++;
            const std::wstring normPath = str::NormalizeWindowsPath(std::wstring_view(valName, vLen));
            const std::string fileNameUtf8 = str::WideToUtf8(fs::path(normPath).filename().wstring());
            const auto matches = ctx.rules.matchText(fileNameUtf8);
            if (!matches.empty() && !sig::IsKnownLegitWindowsBinary(normPath)) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Suspicious;
                f.severity = matches.front().rule->severity;
                f.confidence = 70;
                f.title = std::string("Suspicious ") + src + " Entry: " + fileNameUtf8;
                f.description = "Program Compatibility Assistant recorded execution matching " + matches.front().matchedDetail;
                f.path = str::WideToUtf8(normPath);
                f.evidence["source"] = src;
                ctx.emitFinding(std::move(f));
            }
        }
    };
    scanPcaKey(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", "PCA_Store");
    scanPcaKey(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted", "PCA_Persisted");

    // 3. Prefetch integrity, wiped Prefetch & duplicate Prefetch check
    {
        wchar_t winDirBuf[MAX_PATH]{};
        GetWindowsDirectoryW(winDirBuf, MAX_PATH);
        const fs::path prefetchDir = fs::path(winDirBuf) / L"Prefetch";
        std::error_code ec;
        if (fs::exists(prefetchDir, ec)) {
            int pfCount = 0;
            std::map<std::string, std::vector<std::wstring>> baseNameMap;
            for (const auto& entry : fs::directory_iterator(prefetchDir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) { ec.clear(); continue; }
                if (!entry.is_regular_file(ec)) continue;
                if (str::ToLowerWide(entry.path().extension().wstring()) != L".pf") continue;
                pfCount++;
                mr.itemsChecked++;

                const std::string fname = str::WideToUtf8(entry.path().filename().wstring());
                const auto dash = fname.rfind('-');
                const std::string exePart = (dash != std::string::npos) ? fname.substr(0, dash) : fname;
                baseNameMap[str::ToLowerAscii(exePart)].push_back(entry.path().wstring());

                const auto matches = ctx.rules.matchText(exePart);
                if (!matches.empty()) {
                    WIN32_FILE_ATTRIBUTE_DATA fad{};
                    std::string tsIso;
                    std::int64_t tsEpoch = 0;
                    if (GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) {
                        tsIso = str::FileTimeToIso8601(fad.ftLastWriteTime);
                        tsEpoch = str::FileTimeToEpochSeconds(fad.ftLastWriteTime);
                    }
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::Suspicious;
                    f.severity = Severity::High;
                    f.confidence = 80;
                    f.title = "Suspicious Prefetch Artifact: " + fname;
                    f.description = "Prefetch entry confirms execution matching " + matches.front().matchedDetail;
                    f.path = str::WideToUtf8(entry.path().wstring());
                    f.timestampIso = tsIso;
                    f.timestampEpoch = tsEpoch;
                    ctx.emitFinding(std::move(f));
                    ctx.emitTimeline({ tsIso, tsEpoch, "Prefetch", "Executed", exePart, fname, Severity::High });
                }
            }

            if (pfCount < 5) {
                if (IsCurrentProcessAdmin()) {
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::AntiForensics;
                    f.severity = Severity::High;
                    f.confidence = 80;
                    f.title = "Prefetch Folder Nearly Empty / Possibly Wiped";
                    f.description = "Only " + std::to_string(pfCount) + " .pf files found in C:\\Windows\\Prefetch. Healthy active systems usually contain dozens/hundreds.";
                    f.evidence["pf_count"] = std::to_string(pfCount);
                    ctx.emitFinding(std::move(f));
                } else {
                    mr.accessDenied++;
                }
            }

            // Duplicate Prefetch (same exe name executed from multiple distinct paths / hashes)
            for (const auto& [exe, paths] : baseNameMap) {
                if (paths.size() >= 3) {
                    const auto matches = ctx.rules.matchText(exe);
                    if (!matches.empty()) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = Bucket::Warnings;
                        f.severity = Severity::Medium;
                        f.confidence = 65;
                        f.title = "Duplicate Prefetch Entries (" + std::to_string(paths.size()) + "x): " + exe;
                        f.description = "Multiple Prefetch hashes exist for the same executable name — often indicates moving/renaming or running copies from different folders.";
                        ctx.emitFinding(std::move(f));
                    }
                }
            }
        } else {
            mr.accessDenied++;
        }
    }

    // 4. Disabled ActivitiesCache / Windows Timeline check (Ocean Anti-Cheat warning)
    {
        ScopedRegKey key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", 0, KEY_READ | KEY_WOW64_64KEY, key.put()) == ERROR_SUCCESS) {
            DWORD val = 1;
            DWORD sz = sizeof(val);
            if (RegQueryValueExW(key.get(), L"EnableActivityFeed", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS && val == 0) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Warnings;
                f.severity = Severity::Medium;
                f.confidence = 75;
                f.title = "ActivitiesCache / Activity Feed Disabled by Policy";
                f.description = "EnableActivityFeed is set to 0, preventing Windows Timeline from logging program activity.";
                ctx.emitFinding(std::move(f));
            }
        }
    }

    // 5. Critical Forensic Services Integrity Check (detect stopped/disabled BAM, SysMain, EventLog, DPS, PcaSvc)
    {
        ScopedServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (scm) {
            static constexpr std::array<const wchar_t*, 5> kCriticalSvcs = {
                L"EventLog", L"SysMain", L"DPS", L"PcaSvc", L"bam"
            };
            for (const wchar_t* svcName : kCriticalSvcs) {
                ScopedServiceHandle svc(OpenServiceW(scm.get(), svcName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
                if (!svc) continue;
                mr.itemsChecked++;
                SERVICE_STATUS_PROCESS ssp{};
                DWORD needed = 0;
                if (QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                    if (ssp.dwCurrentState != SERVICE_RUNNING && std::wstring(svcName) != L"bam") {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = Bucket::AntiForensics;
                        f.severity = Severity::High;
                        f.confidence = 85;
                        f.title = "Forensic Telemetry Service Stopped: " + str::WideToUtf8(svcName);
                        f.description = "Critical Windows tracking service is not running — commonly stopped to hide execution artifacts.";
                        f.evidence["service"] = str::WideToUtf8(svcName);
                        ctx.emitFinding(std::move(f));
                    }
                }
            }
        } else {
            mr.accessDenied++;
        }
    }

    // 6. Amcache / ShimCache / SRUM presence & sanity check
    if (IsCurrentProcessAdmin()) {
        std::error_code ec;
        if (!fs::exists(L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve", ec) && !ec) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::AntiForensics;
            f.severity = Severity::High;
            f.confidence = 80;
            f.title = "Amcache.hve Missing";
            f.description = "Windows Amcache hive is absent — possible anti-forensic tampering.";
            ctx.emitFinding(std::move(f));
        }
        if (!fs::exists(L"C:\\Windows\\System32\\sru\\SRUDB.dat", ec) && !ec) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Warnings;
            f.severity = Severity::Medium;
            f.confidence = 65;
            f.title = "SRUM Database (SRUDB.dat) Missing";
            f.description = "System Resource Utilization Monitor database is absent or inaccessible.";
            ctx.emitFinding(std::move(f));
        }
    } else {
        mr.accessDenied++;
    }

    // ShimCache (AppCompatCache) presence check
    {
        ScopedRegKey scKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
                          0, KEY_READ | KEY_WOW64_64KEY, scKey.put()) == ERROR_SUCCESS) {
            DWORD type = 0, sz = 0;
            if (RegQueryValueExW(scKey.get(), L"AppCompatCache", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS) {
                mr.itemsChecked++;
                if (sz < 256) {
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::AntiForensics;
                    f.severity = Severity::High;
                    f.confidence = 82;
                    f.title = "ShimCache (AppCompatCache) Suspiciously Small / Cleared";
                    f.description = "AppCompatCache binary blob is only " + std::to_string(sz) + " bytes.";
                    ctx.emitFinding(std::move(f));
                }
            }
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked BAM, PCA, Prefetch, ActivitiesCache, Amcache & SRUM";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 8. Native C++ USN Journal Tampering & History Audit (FSCTL_* — no fsutil!)
// ============================================================================
ModuleResult RunUsnJournalAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "usn_journal";
    mr.moduleName = "NTFS USN Journal Tampering & History";

    wchar_t driveBuf[512]{};
    const DWORD dlen = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(driveBuf)), driveBuf);
    int volumesChecked = 0;

    if (dlen > 0 && dlen < std::size(driveBuf)) {
        for (const wchar_t* d = driveBuf; *d; d += wcslen(d) + 1) {
            if (ctx.callbacks.isCancelled()) {
                mr.status = ModuleStatus::Cancelled;
                return mr;
            }
            if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
            wchar_t fsName[64]{};
            if (!GetVolumeInformationW(d, nullptr, 0, nullptr, nullptr, nullptr, fsName, static_cast<DWORD>(std::size(fsName)))) {
                continue;
            }
            if (_wcsicmp(fsName, L"NTFS") != 0) continue;

            std::wstring volPath = L"\\\\.\\";
            volPath.push_back(d[0]);
            volPath.push_back(L':');

            ScopedHandle hVol(CreateFileW(
                volPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, 0, nullptr));
            if (!hVol) {
                mr.accessDenied++;
                continue;
            }
            volumesChecked++;
            const std::string driveLabel = str::WideToUtf8(std::wstring_view(d, 2));

            USN_JOURNAL_DATA_V0 journal{};
            DWORD bytesReturned = 0;
            if (!DeviceIoControl(hVol.get(), FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
                                 &journal, sizeof(journal), &bytesReturned, nullptr)) {
                const DWORD err = GetLastError();
                if (err == ERROR_JOURNAL_NOT_ACTIVE || err == ERROR_JOURNAL_DELETE_IN_PROGRESS) {
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::AntiForensics;
                    f.severity = Severity::Critical;
                    f.confidence = 92;
                    f.title = "USN Change Journal Disabled or Deleted on " + driveLabel;
                    f.description = "NTFS USN journal is not active (error " + std::to_string(err) +
                                    "). Commonly deleted (`fsutil usn deletejournal`) to erase file history.";
                    f.evidence["drive"] = driveLabel;
                    f.evidence["error"] = std::to_string(err);
                    ctx.emitFinding(std::move(f));
                } else {
                    mr.accessDenied++;
                }
                continue;
            }

            // Detect suspiciously tiny/freshly recreated journal (< 256 KB span)
            const std::uint64_t span = static_cast<std::uint64_t>(journal.NextUsn - journal.FirstUsn);
            if (span < 256ULL * 1024ULL) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::AntiForensics;
                f.severity = Severity::High;
                f.confidence = 80;
                f.title = "Suspiciously Small / Recently Recreated USN Journal on " + driveLabel;
                f.description = "USN journal range is only " + str::FormatBytes(span) +
                                ", indicating possible recent reset/recreation.";
                f.evidence["drive"] = driveLabel;
                f.evidence["span_bytes"] = std::to_string(span);
                ctx.emitFinding(std::move(f));
            }

            // Read bounded sample of USN records looking for suspicious create/delete/rename events
            READ_USN_JOURNAL_DATA_V0 readData{};
            readData.StartUsn = (journal.NextUsn > 8 * 1024 * 1024) ? (journal.NextUsn - 8 * 1024 * 1024) : journal.FirstUsn;
            readData.ReasonMask = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
            readData.ReturnOnlyOnClose = 0;
            readData.UsnJournalID = journal.UsnJournalID;

            std::vector<BYTE> buffer(64 * 1024);
            std::uint32_t scannedRecords = 0;
            int flaggedUsn = 0;

            while (scannedRecords < ctx.config.maxUsnRecords) {
                if (ctx.callbacks.isCancelled()) break;
                DWORD br = 0;
                if (!DeviceIoControl(hVol.get(), FSCTL_READ_USN_JOURNAL, &readData, sizeof(readData),
                                     buffer.data(), static_cast<DWORD>(buffer.size()), &br, nullptr)) {
                    break;
                }
                if (br <= sizeof(USN)) break;

                DWORD offset = sizeof(USN);
                while (offset + sizeof(USN_RECORD_V2) <= br && scannedRecords < ctx.config.maxUsnRecords) {
                    const auto* rec = reinterpret_cast<const USN_RECORD_V2*>(buffer.data() + offset);
                    if (rec->RecordLength == 0) break;
                    scannedRecords++;
                    mr.itemsChecked++;

                    if (rec->MajorVersion == 2 && rec->FileNameLength > 0 &&
                        offset + rec->FileNameOffset + rec->FileNameLength <= br) {
                        const std::wstring nameW(
                            reinterpret_cast<const wchar_t*>(buffer.data() + offset + rec->FileNameOffset),
                            rec->FileNameLength / sizeof(wchar_t));
                        const std::wstring extLower = str::ToLowerWide(fs::path(nameW).extension().wstring());
                        if (extLower == L".exe" || extLower == L".dll" || extLower == L".sys" ||
                            extLower == L".rar" || extLower == L".zip" || extLower == L".jar" || extLower == L".lua") {
                            const std::string nameUtf8 = str::WideToUtf8(nameW);
                            const auto matches = ctx.rules.matchText(nameUtf8);
                            if (!matches.empty() && flaggedUsn < 50) {
                                flaggedUsn++;
                                FILETIME ft{};
                                ft.dwLowDateTime = static_cast<DWORD>(rec->TimeStamp.QuadPart & 0xFFFFFFFF);
                                ft.dwHighDateTime = static_cast<DWORD>((rec->TimeStamp.QuadPart >> 32) & 0xFFFFFFFF);
                                const std::string tsIso = str::FileTimeToIso8601(ft);
                                const std::int64_t tsEpoch = str::FileTimeToEpochSeconds(ft);

                                std::string reasonStr;
                                if (rec->Reason & USN_REASON_FILE_DELETE) reasonStr += "DELETE ";
                                if (rec->Reason & USN_REASON_FILE_CREATE) reasonStr += "CREATE ";
                                if (rec->Reason & USN_REASON_RENAME_OLD_NAME) reasonStr += "RENAME_OLD ";
                                if (rec->Reason & USN_REASON_RENAME_NEW_NAME) reasonStr += "RENAME_NEW ";
                                reasonStr = str::Trim(reasonStr);

                                Finding f{};
                                f.module = mr.moduleName;
                                f.bucket = (rec->Reason & USN_REASON_FILE_DELETE) ? Bucket::AntiForensics : Bucket::Suspicious;
                                f.severity = (rec->Reason & USN_REASON_FILE_DELETE) ? Severity::High : Severity::Medium;
                                f.confidence = 75;
                                f.title = "USN Journal [" + reasonStr + "]: " + nameUtf8;
                                f.description = "NTFS journal recorded suspicious file activity matching " + matches.front().matchedDetail;
                                f.path = driveLabel + "\\" + nameUtf8;
                                f.timestampIso = tsIso;
                                f.timestampEpoch = tsEpoch;
                                f.evidence["reason"] = reasonStr;
                                ctx.emitFinding(std::move(f));
                                ctx.emitTimeline({ tsIso, tsEpoch, "USN(" + driveLabel + ")", reasonStr, nameUtf8, matches.front().matchedDetail, f.severity });
                            }
                        }
                    }

                    offset += rec->RecordLength;
                }
                std::memcpy(&readData.StartUsn, buffer.data(), sizeof(USN));
                if (readData.StartUsn >= journal.NextUsn) break;
            }
        }
    }

    mr.status = volumesChecked > 0 ? ModuleStatus::Ok : ModuleStatus::AccessDenied;
    mr.statusDetail = "Checked " + std::to_string(volumesChecked) + " NTFS volume(s)";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 9. Windows Event Log Tampering, Drivers (7045/219/7000/7001), Missing .sys & CodeIntegrity
// ============================================================================
ModuleResult RunEventLogAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "event_logs";
    mr.moduleName = "Event Logs (Clearing, Drivers & CodeIntegrity)";

    auto queryChannel = [&](const wchar_t* channel, const wchar_t* xpath, int maxEvents,
                            const std::function<void(const std::wstring&)>& handler) {
        EVT_HANDLE hResults = EvtQuery(nullptr, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection);
        if (!hResults) {
            const DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED) mr.accessDenied++;
            else mr.itemsSkipped++;
            return;
        }
        EVT_HANDLE events[16]{};
        int seen = 0;
        while (seen < maxEvents && !ctx.callbacks.isCancelled()) {
            DWORD returned = 0;
            if (!EvtNext(hResults, 16, events, 2000, 0, &returned)) break;
            for (DWORD i = 0; i < returned; ++i) {
                mr.itemsChecked++;
                seen++;
                const std::wstring xml = RenderEventXmlW(events[i]);
                if (!xml.empty()) handler(xml);
                EvtClose(events[i]);
            }
        }
        EvtClose(hResults);
    };

    // 1. Security Event 1102 (Audit log cleared)
    queryChannel(L"Security", L"*[System[(EventID=1102)]]", 20, [&](const std::wstring& xml) {
        const std::string ts = ExtractXmlTimeCreated(xml);
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::AntiForensics;
        f.severity = Severity::Critical;
        f.confidence = 95;
        f.title = "Security Event Log Was Cleared (Event ID 1102)";
        f.description = "The Windows Security Audit Log was explicitly wiped. Strong indicator of anti-forensic log clearing.";
        f.timestampIso = ts;
        f.evidence["event_id"] = "1102";
        f.evidence["channel"] = "Security";
        ctx.emitFinding(std::move(f));
        ctx.emitTimeline({ ts, 0, "EventLog", "LogCleared", "Security", "Event 1102", Severity::Critical });
    });

    // 2. System Event 104 (Event log cleared)
    queryChannel(L"System", L"*[System[(EventID=104)]]", 20, [&](const std::wstring& xml) {
        const std::string ts = ExtractXmlTimeCreated(xml);
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::AntiForensics;
        f.severity = Severity::Critical;
        f.confidence = 92;
        f.title = "System / Channel Event Log Was Cleared (Event ID 104)";
        f.description = "An Event Log channel was explicitly cleared.";
        f.timestampIso = ts;
        f.evidence["event_id"] = "104";
        ctx.emitFinding(std::move(f));
        ctx.emitTimeline({ ts, 0, "EventLog", "LogCleared", "System", "Event 104", Severity::Critical });
    });

    // 3. Security Event 3079 (USN Journal deleted on NTFS volume)
    queryChannel(L"Security", L"*[System[(EventID=3079)]]", 20, [&](const std::wstring& xml) {
        const std::string ts = ExtractXmlTimeCreated(xml);
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::AntiForensics;
        f.severity = Severity::Critical;
        f.confidence = 92;
        f.title = "USN Journal Deletion Event Recorded (Event ID 3079)";
        f.description = "Windows Security log recorded a USN change journal deletion event.";
        f.timestampIso = ts;
        f.evidence["event_id"] = "3079";
        f.evidence["channel"] = "Security";
        ctx.emitFinding(std::move(f));
        ctx.emitTimeline({ ts, 0, "EventLog", "UsnDeleted", "NTFS", "Event 3079", Severity::Critical });
    });

    // 4. Driver / Service installs & missing/deleted .sys check (7045, 219, 7000, 7001)
    std::wregex sysPathRegex(LR"(([A-Za-z]:\\[^"<>|\r\n]+?\.sys))", std::regex::icase);
    std::set<std::string> seenMissingDrivers;
    queryChannel(L"System", L"*[System[(EventID=7045 or EventID=219 or EventID=7000 or EventID=7001)]]", 250,
                 [&](const std::wstring& xml) {
                     const std::string evId = ExtractXmlEventId(xml);
                     const std::string ts = ExtractXmlTimeCreated(xml);
                     const std::string xmlUtf8 = str::WideToUtf8(xml);

                     if (str::ContainsCaseInsensitive(xmlUtf8, ".sys")) {
                         std::wsmatch m;
                         if (std::regex_search(xml, m, sysPathRegex)) {
                             const std::wstring sysPath = str::NormalizeWindowsPath(m[1].str());
                             const std::string sysUtf8 = str::WideToUtf8(sysPath);
                             std::error_code ec;
                             if (!fs::exists(fs::path(sysPath), ec) && seenMissingDrivers.insert(str::ToLowerAscii(sysUtf8)).second) {
                                 Finding f{};
                                 f.module = mr.moduleName;
                                 f.bucket = Bucket::AntiForensics;
                                 f.severity = Severity::High;
                                 f.confidence = 82;
                                 f.title = "Missing/Deleted Kernel Driver Referenced in Event " + evId;
                                 f.description = "Service/driver event referenced a .sys file that no longer exists on disk.";
                                 f.path = sysUtf8;
                                 f.timestampIso = ts;
                                 f.evidence["event_id"] = evId;
                                 ctx.emitFinding(std::move(f));
                             }
                         }
                         const auto kw = ctx.rules.matchText(xmlUtf8);
                         if (!kw.empty()) {
                             Finding f{};
                             f.module = mr.moduleName;
                             f.bucket = Bucket::Detects;
                             f.severity = Severity::High;
                             f.confidence = 85;
                             f.title = "Suspicious Driver Event (" + evId + "): " + kw.front().matchedDetail;
                             f.description = "Event log indicates loading or failure of a flagged kernel driver.";
                             f.timestampIso = ts;
                             f.evidence["event_id"] = evId;
                             ctx.emitFinding(std::move(f));
                         }
                     }
                 });

    // 5. Microsoft-Windows-CodeIntegrity/Operational (actual failures/blocks only; skip companion 3089 spam)
    std::map<std::string, int> ciCounts;
    std::map<std::string, std::string> ciLastTime;
    queryChannel(L"Microsoft-Windows-CodeIntegrity/Operational",
                 L"*[System[(EventID=3004 or EventID=3033 or EventID=3077)]]", 100,
                 [&](const std::wstring& xml) {
                     const std::string evId = ExtractXmlEventId(xml);
                     const std::string ts = ExtractXmlTimeCreated(xml);
                     ciCounts[evId]++;
                     if (ciLastTime[evId].empty()) ciLastTime[evId] = ts;
                 });
    for (const auto& [evId, count] : ciCounts) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Suspicious;
        f.severity = Severity::Medium;
        f.confidence = 75;
        f.title = "Code Integrity Violation Event (ID " + evId + ") x" + std::to_string(count);
        f.description = "Windows Code Integrity blocked or flagged an unsigned/invalid image load (" + std::to_string(count) + " occurrence(s)).";
        f.timestampIso = ciLastTime[evId];
        f.evidence["event_id"] = evId;
        f.evidence["count"] = std::to_string(count);
        f.evidence["channel"] = "CodeIntegrity/Operational";
        ctx.emitFinding(std::move(f));
    }

    // 6. PowerShell Script Block Log (Event ID 4104) anti-cheat / bypass command scan
    {
        static constexpr std::array<const char*, 8> kPsIndicators = {
            "wevtutil cl", "deletejournal", "amsiutils", "disablerealtimemonitoring",
            "virtualalloc", "getasynckeystate", "add-type -memberdefinition", "remove-item"
        };
        int psHits = 0;
        queryChannel(L"Microsoft-Windows-PowerShell/Operational", L"*[System[(EventID=4104)]]", 150,
                     [&](const std::wstring& xml) {
                         if (psHits >= 10) return;
                         const std::string xmlUtf8 = str::WideToUtf8(xml);
                         for (const char* ind : kPsIndicators) {
                             if (str::ContainsCaseInsensitive(xmlUtf8, ind) &&
                                 std::string(ind) != "remove-item") {
                                 psHits++;
                                 Finding f{};
                                 f.module = mr.moduleName;
                                 f.bucket = Bucket::Suspicious;
                                 f.severity = Severity::High;
                                 f.confidence = 78;
                                 f.title = std::string("Suspicious PowerShell Script Block: ") + ind;
                                 f.description = "PowerShell Operational Log (4104) recorded command matching '" + std::string(ind) + "'.";
                                 f.timestampIso = ExtractXmlTimeCreated(xml);
                                 f.evidence["event_id"] = "4104";
                                 ctx.emitFinding(std::move(f));
                                 break;
                             }
                         }
                     });
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked Security, System, CI, Driver & PowerShell 4104 logs";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 12. Registry & USB Artifacts Audit (D:\pc-check complete registry checklist)
// ============================================================================
ModuleResult RunRegistryUsbAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "registry_usb";
    mr.moduleName = "Registry Forensics & USB History";

    auto scanValueNamesAndStrings = [&](HKEY root, const wchar_t* subKey, const char* label) {
        ScopedRegKey key;
        if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, key.put()) != ERROR_SUCCESS) return;
        wchar_t valName[1024]{};
        BYTE valData[2048]{};
        for (DWORD i = 0; i < 400; ++i) {
            DWORD vLen = static_cast<DWORD>(std::size(valName));
            DWORD dLen = sizeof(valData);
            DWORD type = 0;
            if (RegEnumValueW(key.get(), i, valName, &vLen, nullptr, &type, valData, &dLen) != ERROR_SUCCESS) break;
            mr.itemsChecked++;
            std::string combined = str::WideToUtf8(std::wstring_view(valName, vLen));
            if (type == REG_SZ || type == REG_EXPAND_SZ) {
                const auto* wptr = reinterpret_cast<const wchar_t*>(valData);
                const std::size_t maxChars = dLen / sizeof(wchar_t);
                const std::size_t actualChars = wcsnlen(wptr, maxChars);
                combined += " | " + str::WideToUtf8(std::wstring_view(wptr, actualChars));
            }
            const auto matches = ctx.rules.matchText(combined);
            if (!matches.empty() && !str::ContainsCaseInsensitive(combined, "\\windows\\regedit.exe")) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Suspicious;
                f.severity = Severity::Medium;
                f.confidence = 65;
                f.title = std::string("Registry Trace (") + label + "): " + matches.front().matchedDetail;
                f.description = "Forensic registry key contains suspicious keyword reference.";
                f.path = combined;
                f.evidence["source"] = label;
                ctx.emitFinding(std::move(f));
            }
        }
    };

    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", "RunMRU");
    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", "TypedPaths");
    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", "RecentDocs");
    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppSwitched", "AppSwitched");
    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\WinRAR\\DialogEditHistory\\ExtrPath", "WinRAR_ExtrPath");
    scanValueNamesAndStrings(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DirectInput\\MostRecentApplication", "DirectInput");
    scanValueNamesAndStrings(HKEY_CLASSES_ROOT, L"Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", "MuiCache");
    scanValueNamesAndStrings(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\RADAR\\HeapLeakDetection\\DiagnosedApplications", "RADAR");

    // USBSTOR connected device inventory (informational)
    {
        ScopedRegKey usbKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 0, KEY_READ | KEY_WOW64_64KEY, usbKey.put()) == ERROR_SUCCESS) {
            wchar_t devName[512]{};
            int usbCount = 0;
            for (DWORD i = 0;; ++i) {
                DWORD sz = static_cast<DWORD>(std::size(devName));
                if (RegEnumKeyExW(usbKey.get(), i, devName, &sz, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                usbCount++;
                mr.itemsChecked++;
            }
            if (usbCount > 0) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Integrity;
                f.severity = Severity::Info;
                f.confidence = 90;
                f.title = "USB Storage History: " + std::to_string(usbCount) + " Device Type(s) Recorded";
                f.description = "USBSTOR contains historical removable storage device entries. Cross-check with BAM/USN if external cheat execution is suspected.";
                f.evidence["usbstor_count"] = std::to_string(usbCount);
                ctx.emitFinding(std::move(f));
            }
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Audited RunMRU, TypedPaths, RecentDocs, MuiCache, AppSwitched, WinRAR, DirectInput, RADAR & USBSTOR";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 13. Optional Browser History / Web Panel Scanner (Native SQLite on temp copy)
// ============================================================================
ModuleResult RunBrowserHistoryAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "browser_history";
    mr.moduleName = "Browser History & Web Panel Scanner (Opt-In)";

    if (!ctx.config.enableBrowserHistory) {
        mr.status = ModuleStatus::Skipped;
        mr.statusDetail = "Disabled (opt-in privacy toggle)";
        return mr;
    }

    wchar_t localAppData[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH) == 0) {
        mr.status = ModuleStatus::Unavailable;
        mr.statusDetail = "LOCALAPPDATA unavailable";
        return mr;
    }

    const std::array<std::pair<std::string, fs::path>, 3> browsers = {{
        { "Chrome", fs::path(localAppData) / L"Google\\Chrome\\User Data" },
        { "Edge",   fs::path(localAppData) / L"Microsoft\\Edge\\User Data" },
        { "Brave",  fs::path(localAppData) / L"BraveSoftware\\Brave-Browser\\User Data" }
    }};

    wchar_t tempDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tempDir);

    static constexpr std::array<const char*, 12> kWebKeywords = {
        "aimbot", "wallhack", "spoofer", "cheat", "bypass", "injector",
        "keyauth", "unknowncheats", "mpgh", "hwid", "panel", "modmenu"
    };

    int hits = 0;
    for (const auto& [browserName, userData] : browsers) {
        std::error_code ec;
        if (!fs::exists(userData, ec)) continue;
        for (const auto& prof : fs::directory_iterator(userData, fs::directory_options::skip_permission_denied, ec)) {
            if (ctx.callbacks.isCancelled()) {
                mr.status = ModuleStatus::Cancelled;
                return mr;
            }
            if (!prof.is_directory(ec)) continue;
            const std::wstring pname = prof.path().filename().wstring();
            if (pname != L"Default" && pname.rfind(L"Profile ", 0) != 0) continue;

            const fs::path historyDb = prof.path() / L"History";
            if (!fs::exists(historyDb, ec)) continue;

            const fs::path tempCopy = fs::path(tempDir) / (L"regix_hist_" + std::to_wstring(GetTickCount64()) + L".db");
            if (!CopyFileW(historyDb.c_str(), tempCopy.c_str(), FALSE)) {
                mr.accessDenied++;
                continue;
            }

            sqlite3* db = nullptr;
            if (sqlite3_open_v2(str::WideToUtf8(tempCopy.wstring()).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
                const char* sql =
                    "SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch','localtime') "
                    "FROM urls ORDER BY last_visit_time DESC LIMIT 1500;";
                sqlite3_stmt* stmt = nullptr;
                if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
                    while (sqlite3_step(stmt) == SQLITE_ROW && hits < 100) {
                        mr.itemsChecked++;
                        const auto* u = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                        const auto* t = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
                        const auto* ts = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
                        const std::string url = u ? u : "";
                        const std::string title = t ? t : "";
                        const std::string timeStr = ts ? ts : "";

                        const std::string combined = url + " " + title;
                        for (const char* kw : kWebKeywords) {
                            if (str::ContainsCaseInsensitive(combined, kw)) {
                                hits++;
                                Finding f{};
                                f.module = mr.moduleName;
                                f.bucket = Bucket::Suspicious;
                                f.severity = Severity::Low;
                                f.confidence = 50;
                                f.title = browserName + " History Match (" + std::string(kw) + ")";
                                f.description = title.empty() ? url : title;
                                f.path = url;
                                f.timestampIso = timeStr;
                                f.evidence["browser"] = browserName;
                                f.evidence["profile"] = str::WideToUtf8(pname);
                                ctx.emitFinding(std::move(f));
                                break;
                            }
                        }
                    }
                    sqlite3_finalize(stmt);
                }
                sqlite3_close(db);
            }
            DeleteFileW(tempCopy.c_str());
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked Chromium browser history natively (read-only temp copy)";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 14. Optional ADB Emulator Check (KellerSS-inspired read-only check)
// ============================================================================
ModuleResult RunAdbEmulatorAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "adb_emulator";
    mr.moduleName = "ADB Android Emulator Check (Opt-In)";

    if (!ctx.config.enableAdbEmulatorCheck) {
        mr.status = ModuleStatus::Skipped;
        mr.statusDetail = "Disabled (opt-in)";
        return mr;
    }

    wchar_t foundPath[MAX_PATH]{};
    const DWORD len = SearchPathW(nullptr, L"adb.exe", nullptr, MAX_PATH, foundPath, nullptr);
    if (len == 0) {
        mr.status = ModuleStatus::Unavailable;
        mr.statusDetail = "adb.exe not found in PATH";
        return mr;
    }

    // Run read-only 'adb devices' safely with captured stdout
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE hReadRaw = nullptr, hWriteRaw = nullptr;
    if (!CreatePipe(&hReadRaw, &hWriteRaw, &sa, 0)) {
        mr.status = ModuleStatus::Error;
        mr.statusDetail = "CreatePipe failed";
        return mr;
    }
    ScopedHandle hRead(hReadRaw);
    ScopedHandle hWrite(hWriteRaw);
    SetHandleInformation(hRead.get(), HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite.get();
    si.hStdError = hWrite.get();
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + std::wstring(foundPath) + L"\" devices";
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        mr.status = ModuleStatus::Error;
        mr.statusDetail = "Failed to launch adb.exe";
        return mr;
    }
    hWrite.reset();
    WaitForSingleObject(pi.hProcess, 5000);
    std::string output;
    char buf[1024]{};
    DWORD br = 0;
    while (ReadFile(hRead.get(), buf, sizeof(buf) - 1, &br, nullptr) && br > 0) {
        buf[br] = '\0';
        output += buf;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    mr.itemsChecked++;

    Finding f{};
    f.module = mr.moduleName;
    f.bucket = Bucket::Integrity;
    f.severity = Severity::Info;
    f.confidence = 90;
    f.title = "ADB Devices Output";
    f.description = str::Trim(output);
    ctx.emitFinding(std::move(f));

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Read-only ADB device query complete";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

} // namespace regix::scanners
