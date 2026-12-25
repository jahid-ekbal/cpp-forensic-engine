#include "core/scanners/scanners.hpp"
#include "core/common/raii.hpp"
#include "core/common/signature.hpp"
#include "core/common/string_util.hpp"
#include "core/crypto/hash.hpp"
#include "core/crypto/pe_analyzer.hpp"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <vector>

namespace fs = std::filesystem;

namespace regix::scanners {

namespace {

using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(
    HANDLE ThreadHandle,
    ULONG ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength);

constexpr ULONG kThreadQuerySetWin32StartAddress = 9;

struct LoadedModuleRange {
    std::uintptr_t start = 0;
    std::uintptr_t end = 0;
    std::string path;
};

std::vector<LoadedModuleRange> GetProcessModules(HANDLE hProc) {
    std::vector<LoadedModuleRange> ranges;
    std::vector<HMODULE> mods(512);
    DWORD needed = 0;
    if (!EnumProcessModulesEx(hProc, mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL)) {
        return ranges;
    }
    const std::size_t count = (std::min)(mods.size(), static_cast<std::size_t>(needed / sizeof(HMODULE)));
    ranges.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        MODULEINFO mi{};
        if (!GetModuleInformation(hProc, mods[i], &mi, sizeof(mi))) continue;
        wchar_t pathW[1024]{};
        GetModuleFileNameExW(hProc, mods[i], pathW, static_cast<DWORD>(std::size(pathW)));
        LoadedModuleRange r{};
        r.start = reinterpret_cast<std::uintptr_t>(mi.lpBaseOfDll);
        r.end = r.start + mi.SizeOfImage;
        r.path = str::WideToUtf8(str::NormalizeWindowsPath(pathW));
        ranges.push_back(std::move(r));
    }
    return ranges;
}

bool AddressInRanges(const std::vector<LoadedModuleRange>& ranges, std::uintptr_t addr) {
    for (const auto& r : ranges) {
        if (addr >= r.start && addr < r.end) return true;
    }
    return false;
}

} // namespace

// ============================================================================
// 6. Real Process Memory / VAD / Manual-Map / Rogue-Thread Scanner
//    (Zero mock data — uses real VirtualQueryEx + NtQueryInformationThread)
// ============================================================================
ModuleResult RunMemoryVadAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "memory_vad";
    mr.moduleName = "Process Memory, VAD & Manual-Map Scanner";

    const auto allProcs = ListRunningProcesses();
    std::vector<ProcessInfo> targets;
    std::set<std::uint32_t> added;

    for (const auto& p : allProcs) {
        if (p.pid == 0 || p.pid == 4 || p.pid == GetCurrentProcessId()) continue;
        const bool manualTarget = std::find(ctx.config.targetPids.begin(), ctx.config.targetPids.end(), p.pid) != ctx.config.targetPids.end();
        const bool autoTarget = ctx.config.autoDetectEmulators && p.isLikelyEmulator;
        if (manualTarget || autoTarget) {
            if (added.insert(p.pid).second) {
                targets.push_back(p);
            }
        }
    }

    if (targets.empty()) {
        mr.status = ModuleStatus::Ok;
        mr.statusDetail = "No matching target/emulator processes running (select a PID manually in GUI to inspect any process).";
        mr.durationMs = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        return mr;
    }

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto ntQueryThread = hNtdll
                             ? reinterpret_cast<NtQueryInformationThreadFn>(GetProcAddress(hNtdll, "NtQueryInformationThread"))
                             : nullptr;

    for (const auto& target : targets) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        ctx.log(LogLevel::Info, "Scanning virtual memory of " + target.name + " (PID " + std::to_string(target.pid) + ")...");

        ScopedHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, target.pid));
        if (!hProc) {
            mr.accessDenied++;
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Integrity;
            f.severity = Severity::Info;
            f.confidence = 100;
            f.title = "Memory Inspection Access Denied: " + target.name;
            f.description = "OpenProcess failed with error " + std::to_string(GetLastError()) +
                            ". Process may be protected (PPL/anti-cheat) or exited.";
            f.evidence["pid"] = std::to_string(target.pid);
            f.evidence["error"] = std::to_string(GetLastError());
            ctx.emitFinding(std::move(f));
            continue;
        }

        const auto modRanges = GetProcessModules(hProc.get());

        // 1. Check unsigned/unusual loaded DLLs inside target process
        int unsignedDlls = 0;
        for (const auto& mod : modRanges) {
            if (ctx.callbacks.isCancelled()) break;
            if (mod.path.empty()) continue;
            const std::wstring wpath = str::Utf8ToWide(mod.path);
            if (sig::IsInUnusualExecutionPath(wpath)) {
                const auto sigInfo = sig::VerifyFileSignature(wpath);
                if (sigInfo.state != sig::SignatureState::Valid) {
                    unsignedDlls++;
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::Detects;
                    f.severity = Severity::High;
                    f.confidence = 85;
                    f.title = "Unsigned DLL Loaded From Unusual Path in " + target.name;
                    f.description = "Injected/unusual module loaded from temporary or writable directory.";
                    f.path = mod.path;
                    f.evidence["pid"] = std::to_string(target.pid);
                    f.evidence["signature"] = sig::ToString(sigInfo.state);
                    ctx.emitFinding(std::move(f));
                }
            }
        }

        // 1b. Module Stomping / .text section tampering check against clean disk copy (up to 15 system/target DLLs)
        int stompedChecked = 0;
        for (const auto& mod : modRanges) {
            if (ctx.callbacks.isCancelled() || stompedChecked >= 15) break;
            if (mod.path.empty()) continue;
            const std::wstring wpath = str::Utf8ToWide(mod.path);
            if (!sig::IsInWindowsSystemPath(wpath)) continue;
            stompedChecked++;

            std::ifstream diskFile(wpath, std::ios::binary);
            if (!diskFile) continue;
            std::array<std::uint8_t, 4096> diskHdr{};
            diskFile.read(reinterpret_cast<char*>(diskHdr.data()), static_cast<std::streamsize>(diskHdr.size()));
            if (diskFile.gcount() < 512) continue;

            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(diskHdr.data());
            if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
                static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > static_cast<std::size_t>(diskFile.gcount())) {
                continue;
            }
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(diskHdr.data() + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) continue;

            const auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD s = 0; s < nt->FileHeader.NumberOfSections && s < 16; ++s) {
                char sname[9]{};
                std::memcpy(sname, sec[s].Name, 8);
                if (std::strcmp(sname, ".text") != 0 || sec[s].SizeOfRawData < 4096) continue;

                // Compare a 4 KB slice from .text entry (skipping first 16 bytes for benign hooks)
                std::array<std::uint8_t, 2048> diskCode{};
                std::array<std::uint8_t, 2048> memCode{};
                diskFile.seekg(static_cast<std::streamoff>(sec[s].PointerToRawData) + 64, std::ios::beg);
                diskFile.read(reinterpret_cast<char*>(diskCode.data()), static_cast<std::streamsize>(diskCode.size()));
                if (diskFile.gcount() != static_cast<std::streamsize>(diskCode.size())) break;

                SIZE_T br = 0;
                const auto memPtr = reinterpret_cast<LPCVOID>(mod.start + sec[s].VirtualAddress + 64);
                if (ReadProcessMemory(hProc.get(), memPtr, memCode.data(), memCode.size(), &br) && br == memCode.size()) {
                    std::size_t diffBytes = 0;
                    for (std::size_t k = 0; k < memCode.size(); ++k) {
                        if (diskCode[k] != memCode[k]) diffBytes++;
                    }
                    if (diffBytes > 256) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = Bucket::Detects;
                        f.severity = Severity::Critical;
                        f.confidence = 92;
                        f.title = "Possible Module Stomping (.text Mismatch): " + target.name;
                        f.description = "Loaded system DLL .text section differs heavily (" + std::to_string(diffBytes) +
                                        "/2048 bytes) from its clean on-disk copy.";
                        f.path = mod.path;
                        f.evidence["pid"] = std::to_string(target.pid);
                        f.evidence["diff_bytes"] = std::to_string(diffBytes);
                        ctx.emitFinding(std::move(f));
                    }
                }
                break;
            }
        }

        // 2. Real VirtualQueryEx walk for unbacked executable regions (RX/RWX), PEB-unlinked DLLs & manual-mapped PE headers
        std::uintptr_t address = 0;
        MEMORY_BASIC_INFORMATION mbi{};
        int unbackedRwxCount = 0;
        int unbackedPeCount = 0;
        int pebUnlinkedCount = 0;

        while (VirtualQueryEx(hProc.get(), reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (ctx.callbacks.isCancelled()) {
                mr.status = ModuleStatus::Cancelled;
                return mr;
            }
            mr.itemsChecked++;

            const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            const std::uintptr_t nextAddr = base + mbi.RegionSize;
            if (nextAddr <= address) break; // overflow guard
            address = nextAddr;

            if (mbi.State != MEM_COMMIT) continue;
            const DWORD prot = mbi.Protect & 0xFF;
            const bool isRwx = (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
            const bool isExec = isRwx || (prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ);
            if (!isExec) continue;

            // Check if region has a file backing
            wchar_t mappedBuf[1024]{};
            const DWORD mappedLen = GetMappedFileNameW(hProc.get(), mbi.AllocationBase, mappedBuf, static_cast<DWORD>(std::size(mappedBuf)));
            const bool hasBackingFile = (mappedLen > 0);
            // Detect PEB-unlinked MEM_IMAGE executable DLL (hidden from EnumProcessModulesEx!)
            if (hasBackingFile && mbi.Type == MEM_IMAGE && !AddressInRanges(modRanges, base) && pebUnlinkedCount < 5) {
                pebUnlinkedCount++;
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Detects;
                f.severity = Severity::Critical;
                f.confidence = 90;
                f.title = "PEB-Unlinked Hidden Module Detected: " + target.name;
                f.description = "Executable MEM_IMAGE region exists in process memory but is hidden from the PEB module list.";
                f.path = str::WideToUtf8(str::NormalizeWindowsPath(mappedBuf));
                f.evidence["pid"] = std::to_string(target.pid);
                ctx.emitFinding(std::move(f));
            }

            const bool isPrivateUnbacked = (mbi.Type == MEM_PRIVATE && !hasBackingFile && !AddressInRanges(modRanges, base));

            if (!isPrivateUnbacked) continue;

            // Read first 4 KB to look for MZ + PE\0\0 manual-mapped header (safe capped read)
            std::array<std::uint8_t, 4096> headerBuf{};
            SIZE_T bytesRead = 0;
            bool hasPeHeader = false;
            if (mbi.RegionSize >= 512 &&
                ReadProcessMemory(hProc.get(), mbi.BaseAddress, headerBuf.data(),
                                  (std::min)(headerBuf.size(), mbi.RegionSize), &bytesRead) &&
                bytesRead >= 128) {
                const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(headerBuf.data());
                if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                    static_cast<std::size_t>(dos->e_lfanew) + sizeof(DWORD) <= bytesRead) {
                    DWORD peSig = 0;
                    std::memcpy(&peSig, headerBuf.data() + dos->e_lfanew, sizeof(peSig));
                    hasPeHeader = (peSig == IMAGE_NT_SIGNATURE);
                }
            }

            if (hasPeHeader && unbackedPeCount < 10) {
                unbackedPeCount++;
                char addrBuf[32]{};
                std::snprintf(addrBuf, sizeof(addrBuf), "0x%016llX", static_cast<unsigned long long>(base));
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Detects;
                f.severity = Severity::Critical;
                f.confidence = 95;
                f.title = "Manual-Mapped PE Image in Private Memory: " + target.name;
                f.description = "Unbacked MEM_PRIVATE executable region contains a valid MZ/PE header (classic manual-mapped DLL/cheat injection).";
                f.path = target.path;
                f.evidence["pid"] = std::to_string(target.pid);
                f.evidence["address"] = addrBuf;
                f.evidence["size"] = str::FormatBytes(mbi.RegionSize);
                f.evidence["protect"] = isRwx ? "PAGE_EXECUTE_READWRITE" : "PAGE_EXECUTE_READ";
                f.evidence["type"] = "MEM_PRIVATE";
                ctx.emitFinding(std::move(f));
            } else if (isRwx && mbi.RegionSize >= 64 * 1024 && unbackedRwxCount < 10) {
                // Note: JIT engines (like Android emulators!) legitimately allocate private RWX regions.
                // Report with honest confidence/bucket so analysts can differentiate JIT vs injection.
                unbackedRwxCount++;
                char addrBuf[32]{};
                std::snprintf(addrBuf, sizeof(addrBuf), "0x%016llX", static_cast<unsigned long long>(base));
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Suspicious;
                f.severity = target.isLikelyEmulator ? Severity::Low : Severity::High;
                f.confidence = target.isLikelyEmulator ? 45 : 75;
                f.title = "Unbacked Private RWX Memory Region: " + target.name;
                f.description = target.isLikelyEmulator
                                    ? "Large private RWX region found. Android emulators allocate RWX JIT buffers legitimately; inspect size/threads if suspicious."
                                    : "Large unbacked MEM_PRIVATE RWX region found with no backing file on disk.";
                f.path = target.path;
                f.evidence["pid"] = std::to_string(target.pid);
                f.evidence["address"] = addrBuf;
                f.evidence["size"] = str::FormatBytes(mbi.RegionSize);
                f.evidence["protect"] = "PAGE_EXECUTE_READWRITE";
                ctx.emitFinding(std::move(f));
            }
        }

        // 3. Thread start-address verification via NtQueryInformationThread
        if (ntQueryThread) {
            ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            if (snap) {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                int rogueThreads = 0;
                if (Thread32First(snap.get(), &te)) {
                    do {
                        if (te.th32OwnerProcessID != target.pid) continue;
                        ScopedHandle hThread(OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID));
                        if (!hThread) continue;
                        PVOID startAddr = nullptr;
                        if (ntQueryThread(hThread.get(), kThreadQuerySetWin32StartAddress, &startAddr, sizeof(startAddr), nullptr) == 0 && startAddr) {
                            const auto sa = reinterpret_cast<std::uintptr_t>(startAddr);
                            if (!modRanges.empty() && !AddressInRanges(modRanges, sa) && rogueThreads < 5) {
                                rogueThreads++;
                                char addrBuf[32]{};
                                std::snprintf(addrBuf, sizeof(addrBuf), "0x%016llX", static_cast<unsigned long long>(sa));
                                Finding f{};
                                f.module = mr.moduleName;
                                f.bucket = Bucket::Detects;
                                f.severity = Severity::High;
                                f.confidence = 85;
                                f.title = "Thread Start Address Outside Loaded Modules: " + target.name;
                                f.description = "Thread entry point resides in unbacked memory (potential manual-map / shellcode injection).";
                                f.path = target.path;
                                f.evidence["pid"] = std::to_string(target.pid);
                                f.evidence["tid"] = std::to_string(te.th32ThreadID);
                                f.evidence["start_address"] = addrBuf;
                                ctx.emitFinding(std::move(f));
                            }
                        }
                    } while (Thread32Next(snap.get(), &te));
                }
            }
        }
        (void)unsignedDlls;
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Scanned " + std::to_string(targets.size()) + " target process(es) with VirtualQueryEx";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 7. Multi-Drive PE, Packer, Macro, Extension-Mismatch, Rule & VT Scanner
// ============================================================================
namespace {

bool ShouldSkipDirectory(const std::wstring& lowerPath) {
    static constexpr std::array<std::wstring_view, 9> kSkip = {
        L"\\windows\\winsxs",
        L"\\windows\\installer",
        L"\\node_modules\\",
        L"\\.git\\",
        L"\\steamapps\\",
        L"\\program files\\windowsapps",
        L"\\system volume information",
        L"\\$recycle.bin",
        L"\\windows\\softwaredistribution"
    };
    for (auto s : kSkip) {
        if (lowerPath.find(s) != std::wstring::npos) return true;
    }
    return false;
}

} // namespace

ModuleResult RunStoragePeScanAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "storage_pe_scan";
    mr.moduleName = "Multi-Drive PE, Packer, Macro & VT Scanner";

    std::vector<fs::path> scanRoots;
    wchar_t driveBuf[512]{};
    const DWORD driveLen = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(driveBuf)), driveBuf);
    if (driveLen > 0 && driveLen < std::size(driveBuf)) {
        for (const wchar_t* d = driveBuf; *d; d += wcslen(d) + 1) {
            if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
            const fs::path root(d);
            std::error_code ec;
            for (const wchar_t* sub : { L"Users", L"ProgramData", L"Temp" }) {
                const fs::path candidate = root / sub;
                if (fs::exists(candidate, ec) && !ec) {
                    scanRoots.push_back(candidate);
                }
            }
        }
    }

    int flaggedFiles = 0;
    constexpr int kMaxFlaggedFindings = 200;

    for (const auto& root : scanRoots) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        ctx.log(LogLevel::Info, "Scanning storage root: " + str::WideToUtf8(root.wstring()));

        std::error_code ec;
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        for (; it != end; it.increment(ec)) {
            if (ctx.callbacks.isCancelled()) {
                mr.status = ModuleStatus::Cancelled;
                return mr;
            }
            if (ec) {
                mr.accessDenied++;
                ec.clear();
                continue;
            }

            const auto& entryPath = it->path();
            const std::wstring lowerFull = str::ToLowerWide(entryPath.wstring());
            if (it->is_directory(ec)) {
                if (ShouldSkipDirectory(lowerFull)) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (ec || !it->is_regular_file(ec)) {
                ec.clear();
                continue;
            }

            const std::wstring extLower = str::ToLowerWide(entryPath.extension().wstring());
            const bool isExecExt = pe::IsExecutableExtension(extLower);
            const bool isDisguiseExt = pe::IsDisguiseCandidateExtension(extLower);
            if (!isExecExt && !isDisguiseExt) continue;

            const auto fsize = it->file_size(ec);
            if (ec) { ec.clear(); mr.itemsSkipped++; continue; }
            if (fsize < ctx.config.minPeSizeBytes || fsize > ctx.config.maxPeSizeBytes) {
                mr.itemsSkipped++;
                continue;
            }

            mr.itemsChecked++;
            const std::wstring fileNameW = entryPath.filename().wstring();
            const std::string fileNameUtf8 = str::WideToUtf8(fileNameW);
            const std::string pathUtf8 = str::WideToUtf8(entryPath.wstring());

            // Keyword check first (skip legitimate Windows binaries)
            const auto kwMatches = ctx.rules.matchText(fileNameUtf8);

            // Disguise extension candidates: quickly check magic bytes only if > 0
            const pe::PeAnalysisResult peRes = pe::AnalyzePeFile(entryPath.wstring(), 4 * 1024 * 1024);

            // Skip non-PE, non-disguised regular files
            if (!peRes.isValidPe && !peRes.isArchiveDisguised) continue;

            // False-positive guard: genuine signed Microsoft binary in real Windows directory
            if (sig::IsKnownLegitWindowsBinary(entryPath.wstring())) continue;

            const bool suspiciousExtension = peRes.extensionMismatch;
            const bool suspiciousPacker = peRes.isPacked && (peRes.detectedPacker == "VMProtect" ||
                                                             peRes.detectedPacker == "Themida/WinLicense" ||
                                                             peRes.detectedPacker == "UPX");
            const bool suspiciousMacro = peRes.hasAutoHotkeyMarker || peRes.hasAutoItMarker;
            const bool suspiciousKeyword = !kwMatches.empty();

            if (!suspiciousExtension && !suspiciousPacker && !suspiciousMacro && !suspiciousKeyword) {
                continue;
            }

            // Verify signature to cut false positives on legitimately packed signed commercial software
            const auto sigInfo = sig::VerifyFileSignature(entryPath.wstring());
            if (!suspiciousExtension && !suspiciousKeyword && sigInfo.state == sig::SignatureState::Valid && sigInfo.isMicrosoft) {
                continue;
            }

            // NTFS Alternate Data Stream (ADS) hidden executable check inside high-risk directories
            if (suspiciousExtension || suspiciousKeyword) {
                WIN32_FIND_STREAM_DATA fsd{};
                HANDLE hStream = FindFirstStreamW(entryPath.c_str(), FindStreamInfoStandard, &fsd, 0);
                if (hStream != INVALID_HANDLE_VALUE) {
                    do {
                        const std::wstring sname(fsd.cStreamName);
                        if (sname != L"::$DATA" && sname.find(L":Zone.Identifier") == std::wstring::npos &&
                            (str::ContainsCaseInsensitive(sname, L".exe") || str::ContainsCaseInsensitive(sname, L".dll") ||
                             str::ContainsCaseInsensitive(sname, L".sys") || fsd.StreamSize.QuadPart > 16384)) {
                            Finding af{};
                            af.module = mr.moduleName;
                            af.bucket = Bucket::AntiForensics;
                            af.severity = Severity::High;
                            af.confidence = 82;
                            af.title = "Hidden NTFS Alternate Data Stream: " + fileNameUtf8;
                            af.description = "Unexpected hidden stream '" + str::WideToUtf8(sname) + "' (" +
                                             str::FormatBytes(static_cast<std::uint64_t>(fsd.StreamSize.QuadPart)) + ").";
                            af.path = pathUtf8;
                            ctx.emitFinding(std::move(af));
                        }
                    } while (FindNextStreamW(hStream, &fsd));
                    FindClose(hStream);
                }
            }

            if (flaggedFiles >= kMaxFlaggedFindings) continue;
            flaggedFiles++;

            const std::string sha256 = crypto::ComputeFileSha256(entryPath.wstring(), ctx.callbacks.cancelToken);
            const auto hashMatches = ctx.rules.matchHash(sha256);

            Finding f{};
            f.module = mr.moduleName;
            f.path = pathUtf8;
            f.sha256 = sha256;
            f.evidence["size"] = str::FormatBytes(fsize);
            f.evidence["signature"] = sig::ToString(sigInfo.state);
            if (!sigInfo.signer.empty()) f.evidence["signer"] = sigInfo.signer;
            if (peRes.isValidPe) f.evidence["arch"] = peRes.is64Bit ? "x64" : "x86";
            if (peRes.isDotNet) f.evidence["dotnet"] = "true";
            if (!peRes.detectedPacker.empty()) f.evidence["packer"] = peRes.detectedPacker;
            if (peRes.maxSectionEntropy > 0.0) {
                char ebuf[16]{};
                std::snprintf(ebuf, sizeof(ebuf), "%.2f", peRes.maxSectionEntropy);
                f.evidence["max_entropy"] = ebuf;
            }

            if (!hashMatches.empty()) {
                f.bucket = Bucket::Detects;
                f.severity = Severity::Critical;
                f.confidence = 99;
                f.title = "Custom Hash Rule Match: " + fileNameUtf8;
                f.description = hashMatches.front().rule->description;
            } else if (suspiciousExtension) {
                f.bucket = Bucket::Warnings;
                f.severity = Severity::High;
                f.confidence = 90;
                f.title = "File Extension Mismatch (" + peRes.actualFileKind + "): " + fileNameUtf8;
                f.description = "File extension does not match its actual internal header (" + peRes.actualFileKind + ").";
            } else if (suspiciousKeyword) {
                f.bucket = kwMatches.front().rule->bucket;
                f.severity = (sigInfo.state == sig::SignatureState::Valid) ? Severity::Low : kwMatches.front().rule->severity;
                f.confidence = (sigInfo.state == sig::SignatureState::Valid) ? 45 : 75;
                f.title = kwMatches.front().rule->name + ": " + fileNameUtf8;
                f.description = kwMatches.front().rule->description + " Matched: " + kwMatches.front().matchedDetail;
            } else if (suspiciousMacro) {
                f.bucket = Bucket::Suspicious;
                f.severity = Severity::Medium;
                f.confidence = 70;
                f.title = std::string(peRes.hasAutoHotkeyMarker ? "Compiled AutoHotkey Macro: " : "Compiled AutoIt Script: ") + fileNameUtf8;
                f.description = "Executable appears compiled with a macro/automation tool (commonly reviewed in anti-cheat audits).";
            } else {
                f.bucket = Bucket::Suspicious;
                f.severity = (sigInfo.state == sig::SignatureState::Valid) ? Severity::Low : Severity::Medium;
                f.confidence = 65;
                f.title = "Packed / Protected Executable (" + peRes.detectedPacker + "): " + fileNameUtf8;
                f.description = "Binary uses packer/protector section markers (" + peRes.detectedPacker + ").";
            }

            // Optional VirusTotal cloud enrichment (NEVER drops finding on failure/unknown/no-key!)
            if (ctx.config.enableVirusTotal && !sha256.empty()) {
                if (!ctx.vtClient.hasApiKey()) {
                    f.cloudStatus = CloudStatus::SkippedNoKey;
                } else if (ctx.vtLookupsUsed < ctx.config.maxVtLookups &&
                           (suspiciousKeyword || suspiciousExtension || !hashMatches.empty())) {
                    const auto vtRes = ctx.vtClient.lookupSha256(sha256, ctx.callbacks.cancelToken, true);
                    ctx.vtLookupsUsed++;
                    f.cloudStatus = vtRes.status;
                    f.cloudMalicious = vtRes.malicious;
                    f.cloudTotal = vtRes.total;
                    f.evidence["vt_status"] = ToString(vtRes.status);
                    f.evidence["vt_detail"] = vtRes.message;
                    if (vtRes.status == CloudStatus::Malicious) {
                        f.bucket = Bucket::Detects;
                        f.severity = Severity::Critical;
                        f.confidence = 99;
                        f.title = "VirusTotal Confirmed Malware (" + std::to_string(vtRes.malicious) + "/" +
                                  std::to_string(vtRes.total) + "): " + fileNameUtf8;
                    }
                }
            }

            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (GetFileAttributesExW(entryPath.c_str(), GetFileExInfoStandard, &fad)) {
                f.timestampIso = str::FileTimeToIso8601(fad.ftLastWriteTime);
                f.timestampEpoch = str::FileTimeToEpochSeconds(fad.ftLastWriteTime);
            }

            ctx.emitFinding(std::move(f));
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked " + std::to_string(mr.itemsChecked) + " files across " + std::to_string(scanRoots.size()) + " root(s)";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

} // namespace regix::scanners
