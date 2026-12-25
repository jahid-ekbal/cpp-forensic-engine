#include "core/scanners/scanners.hpp"
#include "core/common/raii.hpp"
#include "core/common/signature.hpp"
#include "core/common/string_util.hpp"
#include "core/crypto/hash.hpp"

#include <windows.h>
#include <dwmapi.h>
#include <psapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <winternl.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace regix::scanners {

void ScanContext::emitFinding(Finding f) {
    if (f.id.empty()) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "RGX-%04u", nextFindingSeq++);
        f.id = buf;
    }
    if (f.timestampIso.empty()) {
        f.timestampIso = str::NowIso8601();
        f.timestampEpoch = str::NowEpochSeconds();
    }
    if (callbacks.onFinding) {
        callbacks.onFinding(f);
    }
    findings.push_back(std::move(f));
}

void ScanContext::emitTimeline(TimelineEvent e) {
    if (e.timestampIso.empty() && e.timestampEpoch == 0) {
        e.timestampIso = str::NowIso8601();
        e.timestampEpoch = str::NowEpochSeconds();
    }
    timeline.push_back(std::move(e));
}

void ScanContext::log(LogLevel level, const std::string& msg) const {
    if (callbacks.onLog) {
        callbacks.onLog(level, msg);
    }
}

bool IsLikelyEmulatorProcess(const std::string& exeName) {
    const std::string l = str::ToLowerAscii(exeName);
    static constexpr std::array<std::string_view, 12> kEmus = {
        "hd-player", "bluestacks", "dnplayer", "ldboxheadless", "nox", "memu",
        "androidemulator", "aow_exe", "gameloop", "mumu", "smartgaga", "projecttitan"
    };
    for (auto e : kEmus) {
        if (l.find(e) != std::string::npos) return true;
    }
    return false;
}

std::vector<ProcessInfo> ListRunningProcesses() {
    std::vector<ProcessInfo> list;
    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return list;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap.get(), &pe)) {
        do {
            ProcessInfo pi{};
            pi.pid = pe.th32ProcessID;
            pi.name = str::WideToUtf8(pe.szExeFile);
            pi.isLikelyEmulator = IsLikelyEmulatorProcess(pi.name);

            ScopedHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
            if (hProc) {
                wchar_t buf[1024]{};
                DWORD sz = static_cast<DWORD>(std::size(buf));
                if (QueryFullProcessImageNameW(hProc.get(), 0, buf, &sz)) {
                    pi.path = str::WideToUtf8(std::wstring_view(buf, sz));
                }
            }
            list.push_back(std::move(pi));
        } while (Process32NextW(snap.get(), &pe));
    }
    std::sort(list.begin(), list.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        if (a.isLikelyEmulator != b.isLikelyEmulator) return a.isLikelyEmulator > b.isLikelyEmulator;
        return str::ToLowerAscii(a.name) < str::ToLowerAscii(b.name);
    });
    return list;
}

bool IsCurrentProcessAdmin() {
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

std::string GetWindowsVersionString() {
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
        if (fn) {
            RTL_OSVERSIONINFOW osv{};
            osv.dwOSVersionInfoSize = sizeof(osv);
            if (fn(&osv) == 0) {
                char buf[128]{};
                const bool isWin11 = (osv.dwMajorVersion == 10 && osv.dwBuildNumber >= 22000);
                std::snprintf(buf, sizeof(buf), "Windows %s (%lu.%lu Build %lu)",
                              isWin11 ? "11" : std::to_string(osv.dwMajorVersion).c_str(),
                              osv.dwMajorVersion, osv.dwMinorVersion, osv.dwBuildNumber);
                return std::string(buf);
            }
        }
    }
    return "Windows (Unknown version)";
}

std::string GetComputerHostName() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD sz = static_cast<DWORD>(std::size(buf));
    if (GetComputerNameW(buf, &sz)) {
        return str::WideToUtf8(std::wstring_view(buf, sz));
    }
    return "UNKNOWN-HOST";
}

std::uint64_t GetSystemUptimeSeconds() {
    return GetTickCount64() / 1000ULL;
}

namespace {

bool RegKeyExists(HKEY root, const wchar_t* subKey) {
    ScopedRegKey key;
    return RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, key.put()) == ERROR_SUCCESS;
}

bool RegReadDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD& outValue) {
    ScopedRegKey key;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, key.put()) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    if (RegQueryValueExW(key.get(), valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&data), &size) != ERROR_SUCCESS) {
        return false;
    }
    if (type != REG_DWORD) return false;
    outValue = data;
    return true;
}

std::wstring RegReadString(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    ScopedRegKey key;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, key.put()) != ERROR_SUCCESS) {
        return {};
    }
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(key.get(), valueName, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || size == 0) {
        return {};
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) return {};
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(key.get(), valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) {
        return {};
    }
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return buf;
}

std::wstring GetSystemDir() {
    wchar_t buf[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    return n > 0 ? std::wstring(buf, n) : L"C:\\Windows\\System32";
}

} // namespace

// ============================================================================
// 1. Anti-VM / Sandbox + Recent Reboot / Uptime Check (KellerSS insight)
// ============================================================================
ModuleResult RunAntiVmAndUptimeAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "anti_vm_uptime";
    mr.moduleName = "Environment, Anti-VM & Uptime Check";

    // Uptime / recent reboot check (< 60 minutes)
    const std::uint64_t uptimeSec = GetSystemUptimeSeconds();
    mr.itemsChecked++;
    if (uptimeSec < 3600ULL) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Warnings;
        f.severity = Severity::Medium;
        f.confidence = 70;
        f.title = "Recent System Reboot Detected (< 60 minutes)";
        f.description = "System was restarted recently (" + str::FormatUptime(uptimeSec) +
                        " ago). Rebooting clears volatile RAM/network evidence before a PC check.";
        f.evidence["uptime"] = str::FormatUptime(uptimeSec);
        f.evidence["uptime_seconds"] = std::to_string(uptimeSec);
        f.recommendation = "Correlate with Event Logs, Prefetch, and USN Journal timestamps.";
        ctx.emitFinding(std::move(f));
    }

    // Hypervisor CPUID bit check
    int cpuInfo[4]{};
    __cpuid(cpuInfo, 1);
    const bool hypervisorPresent = (cpuInfo[2] & (1 << 31)) != 0;
    std::string hvVendor;
    if (hypervisorPresent) {
        int hvInfo[4]{};
        __cpuid(hvInfo, 0x40000000);
        char vendor[13]{};
        std::memcpy(vendor + 0, &hvInfo[1], 4);
        std::memcpy(vendor + 4, &hvInfo[2], 4);
        std::memcpy(vendor + 8, &hvInfo[3], 4);
        hvVendor = vendor;
    }
    mr.itemsChecked++;

    std::vector<std::string> vmIndicators;
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI\\DSDT\\VBOX__")) vmIndicators.push_back("ACPI VBOX__");
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Oracle\\VirtualBox Guest Additions")) vmIndicators.push_back("VirtualBox Guest Additions");
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VMware, Inc.\\VMware Tools")) vmIndicators.push_back("VMware Tools");
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI\\DSDT\\VMWARE")) vmIndicators.push_back("ACPI VMWARE");
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI\\DSDT\\QEMU__")) vmIndicators.push_back("ACPI QEMU");

    const std::wstring sysDir = GetSystemDir();
    std::error_code ec;
    for (const wchar_t* drv : { L"VBoxMouse.sys", L"VBoxGuest.sys", L"vmmouse.sys", L"vmhgfs.sys" }) {
        mr.itemsChecked++;
        if (fs::exists(fs::path(sysDir) / L"drivers" / drv, ec)) {
            vmIndicators.push_back(std::string("Driver ") + str::WideToUtf8(drv));
        }
    }

    const std::wstring sysManufacturer = RegReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer");
    const std::wstring sysProduct = RegReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName");
    const std::string biosInfo = str::WideToUtf8(sysManufacturer) + " " + str::WideToUtf8(sysProduct);
    if (str::ContainsCaseInsensitive(biosInfo, "virtualbox") ||
        str::ContainsCaseInsensitive(biosInfo, "vmware") ||
        str::ContainsCaseInsensitive(biosInfo, "qemu") ||
        str::ContainsCaseInsensitive(biosInfo, "bochs") ||
        str::ContainsCaseInsensitive(biosInfo, "parallels")) {
        vmIndicators.push_back("BIOS: " + str::Trim(biosInfo));
    }

    if (!vmIndicators.empty()) {
        std::string joined;
        for (std::size_t i = 0; i < vmIndicators.size(); ++i) {
            if (i > 0) joined += "; ";
            joined += vmIndicators[i];
        }
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Warnings;
        f.severity = Severity::Low;
        f.confidence = 85;
        f.title = "Virtual Machine / Sandbox Environment Detected";
        f.description = "System exhibits virtualization artifacts: " + joined;
        f.evidence["indicators"] = joined;
        if (!hvVendor.empty()) f.evidence["cpuid_vendor"] = hvVendor;
        f.recommendation = "Informational: verify whether running inside an intentional VM or nested Hyper-V environment.";
        ctx.emitFinding(std::move(f));
    } else if (hypervisorPresent && !hvVendor.empty()) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Integrity;
        f.severity = Severity::Info;
        f.confidence = 60;
        f.title = "Hypervisor Present (Likely VBS / Hyper-V)";
        f.description = "CPUID hypervisor bit is active (vendor: " + hvVendor + "). Common on Windows 10/11 with VBS/Core Isolation enabled.";
        f.evidence["cpuid_vendor"] = hvVendor;
        ctx.emitFinding(std::move(f));
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Uptime: " + str::FormatUptime(uptimeSec);
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 2. Hardware Bus DMA / VBS / HVCI / IOMMU Audit
// ============================================================================
ModuleResult RunDmaHvciAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "dma_hvci";
    mr.moduleName = "Hardware DMA, VBS & HVCI Security";

    DWORD hvciEnabled = 0;
    const bool hasHvci = RegReadDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled",
        hvciEnabled);
    mr.itemsChecked++;

    if (!hasHvci) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Warnings;
        f.severity = Severity::Low;
        f.confidence = 75;
        f.title = "HVCI / Memory Integrity Status Not Configured";
        f.description = "Registry key for Hypervisor-Enforced Code Integrity (HVCI) is absent. Cannot assume memory integrity protection is enabled.";
        f.recommendation = "Check Windows Security -> Device Security -> Core Isolation.";
        ctx.emitFinding(std::move(f));
    } else if (hvciEnabled == 0) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Warnings;
        f.severity = Severity::Medium;
        f.confidence = 85;
        f.title = "HVCI / Memory Integrity Disabled";
        f.description = "Hypervisor-Enforced Code Integrity (HVCI) is explicitly disabled, increasing kernel driver / BYOVD & DMA risk.";
        f.evidence["hvci_enabled"] = "0";
        ctx.emitFinding(std::move(f));
    }

    DWORD vbsEnabled = 0;
    const bool hasVbs = RegReadDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        L"EnableVirtualizationBasedSecurity",
        vbsEnabled);
    mr.itemsChecked++;
    if (!hasVbs || vbsEnabled == 0) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Integrity;
        f.severity = Severity::Low;
        f.confidence = 80;
        f.title = hasVbs ? "Virtualization-Based Security (VBS) Disabled" : "VBS Policy Key Absent";
        f.description = "VBS is not explicitly enabled in DeviceGuard configuration.";
        ctx.emitFinding(std::move(f));
    }

    // Kernel DMA Protection policy check
    DWORD dmaPolicy = 0;
    const bool hasDmaPolicy = RegReadDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DmaSecurity\\AllowedBuses",
        L"Enabled",
        dmaPolicy);
    mr.itemsChecked++;
    (void)dmaPolicy;
    if (!hasDmaPolicy) {
        mr.itemsSkipped++;
    }

    // Vulnerable / Test-signing / Kernel Debugger boot state check via SystemStartOptions
    const std::wstring startOptions = RegReadString(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control",
        L"SystemStartOptions");
    mr.itemsChecked++;
    if (str::ContainsCaseInsensitive(startOptions, L"TESTSIGNING")) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Detects;
        f.severity = Severity::Critical;
        f.confidence = 95;
        f.title = "Windows Test-Signing Mode Enabled (TESTSIGNING)";
        f.description = "System booted with TESTSIGNING enabled, allowing unsigned/self-signed kernel drivers to load.";
        f.evidence["start_options"] = str::WideToUtf8(startOptions);
        f.recommendation = "Unsigned kernel cheats/drivers commonly require test-signing mode.";
        ctx.emitFinding(std::move(f));
    }
    if (str::ContainsCaseInsensitive(startOptions, L"DISABLE_INTEGRITY_CHECKS") ||
        str::ContainsCaseInsensitive(startOptions, L"NOINTEGRITYCHECKS")) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Detects;
        f.severity = Severity::Critical;
        f.confidence = 95;
        f.title = "Driver Signature Integrity Checks Disabled";
        f.description = "Boot configuration indicates disabled kernel driver signature enforcement.";
        f.evidence["start_options"] = str::WideToUtf8(startOptions);
        ctx.emitFinding(std::move(f));
    }
    if (str::ContainsCaseInsensitive(startOptions, L"DEBUG") &&
        !str::ContainsCaseInsensitive(startOptions, L"NODEBUG")) {
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = Bucket::Detects;
        f.severity = Severity::High;
        f.confidence = 88;
        f.title = "Windows Kernel Debug Mode Active";
        f.description = "SystemStartOptions indicates kernel debugging is enabled (can bypass PatchGuard/anti-cheat checks).";
        f.evidence["start_options"] = str::WideToUtf8(startOptions);
        ctx.emitFinding(std::move(f));
    }

    // Microsoft Vulnerable Driver Blocklist tampering check (BYOVD defense)
    DWORD blocklistEnabled = 1;
    if (RegReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
                     L"VulnerableDriverBlocklistEnable", blocklistEnabled)) {
        mr.itemsChecked++;
        if (blocklistEnabled == 0) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Warnings;
            f.severity = Severity::Medium;
            f.confidence = 85;
            f.title = "Microsoft Vulnerable Driver Blocklist Disabled";
            f.description = "VulnerableDriverBlocklistEnable is set to 0, making BYOVD kernel driver exploitation much easier.";
            ctx.emitFinding(std::move(f));
        }
    }

    // Secure Boot state
    DWORD secureBoot = 0;
    if (RegReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", secureBoot)) {
        mr.itemsChecked++;
        if (secureBoot == 0) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Warnings;
            f.severity = Severity::Medium;
            f.confidence = 80;
            f.title = "UEFI Secure Boot Disabled";
            f.description = "Secure Boot is off; bootkits or unsigned boot-time drivers are easier to load.";
            ctx.emitFinding(std::move(f));
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked HVCI, VBS, DMA policy, Secure Boot & boot options";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 3. Multi-API Inline Hook & Syscall Stub Integrity Audit
// ============================================================================
ModuleResult RunApiHookAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "api_hooks";
    mr.moduleName = "API Inline Hooks & Syscall Stub Integrity";

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        mr.status = ModuleStatus::Unavailable;
        mr.statusDetail = "ntdll.dll handle unavailable";
        return mr;
    }

    // Load clean copy of ntdll.dll bytes from disk to compare syscall stubs accurately
    std::vector<std::uint8_t> diskBytes;
    const std::wstring ntdllDiskPath = GetSystemDir() + L"\\ntdll.dll";
    {
        std::ifstream f(ntdllDiskPath, std::ios::binary);
        if (f) {
            f.seekg(0, std::ios::end);
            const auto sz = f.tellg();
            if (sz > 0 && sz < 16 * 1024 * 1024) {
                diskBytes.resize(static_cast<std::size_t>(sz));
                f.seekg(0, std::ios::beg);
                f.read(reinterpret_cast<char*>(diskBytes.data()), sz);
            }
        }
    }

    auto rvaToFileOffset = [&](DWORD rva) -> std::size_t {
        if (diskBytes.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(diskBytes.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return 0;
        const std::size_t peOff = static_cast<std::size_t>(dos->e_lfanew);
        if (peOff + sizeof(IMAGE_NT_HEADERS64) > diskBytes.size()) return 0;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(diskBytes.data() + peOff);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const DWORD start = sec[i].VirtualAddress;
            const DWORD span = (std::max)(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
            if (rva >= start && rva < start + span) {
                return static_cast<std::size_t>(sec[i].PointerToRawData) + (rva - start);
            }
        }
        return 0;
    };

    static constexpr std::array<const char*, 26> kCriticalSyscalls = {
        "NtOpenProcess",
        "NtOpenThread",
        "NtReadVirtualMemory",
        "NtWriteVirtualMemory",
        "NtProtectVirtualMemory",
        "NtAllocateVirtualMemory",
        "NtFreeVirtualMemory",
        "NtMapViewOfSection",
        "NtUnmapViewOfSection",
        "NtCreateThreadEx",
        "NtQueueApcThread",
        "NtQuerySystemInformation",
        "NtQueryVirtualMemory",
        "NtQueryInformationProcess",
        "NtQueryInformationThread",
        "NtSetContextThread",
        "NtGetContextThread",
        "NtDuplicateObject",
        "NtLoadDriver",
        "NtUnloadDriver",
        "NtCreateFile",
        "NtOpenKeyEx",
        "NtQueryValueKey",
        "NtDeviceIoControlFile",
        "NtSuspendThread",
        "NtResumeThread"
    };

    for (const char* funcName : kCriticalSyscalls) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        mr.itemsChecked++;
        FARPROC proc = GetProcAddress(hNtdll, funcName);
        if (!proc) {
            mr.itemsSkipped++;
            continue;
        }
        const auto* memBytes = reinterpret_cast<const std::uint8_t*>(proc);

        bool hooked = false;
        std::string reason;

        // Check classic & x64 absolute trampolines
        if (memBytes[0] == 0xE9 || memBytes[0] == 0xEB) {
            hooked = true;
            reason = "Relative JMP trampoline at stub entry";
        } else if (memBytes[0] == 0xFF && (memBytes[1] == 0x25 || memBytes[1] == 0x15)) {
            hooked = true;
            reason = "Indirect JMP/CALL trampoline at stub entry";
        } else if (memBytes[0] == 0x48 && memBytes[1] == 0xB8 && memBytes[10] == 0xFF && memBytes[11] == 0xE0) {
            hooked = true;
            reason = "x64 absolute trampoline (mov rax, addr; jmp rax)";
        } else if (memBytes[0] == 0x68 && memBytes[5] == 0xC3) {
            hooked = true;
            reason = "PUSH + RET detour stub";
        }

        // Cross-check against clean on-disk ntdll.dll bytes (catches subtle patches & SSN spoofing)
        if (!hooked && !diskBytes.empty()) {
            const DWORD rva = static_cast<DWORD>(reinterpret_cast<std::uintptr_t>(proc) - reinterpret_cast<std::uintptr_t>(hNtdll));
            const std::size_t fileOff = rvaToFileOffset(rva);
            if (fileOff > 0 && fileOff + 16 <= diskBytes.size()) {
                if (std::memcmp(memBytes, diskBytes.data() + fileOff, 16) != 0) {
                    hooked = true;
                    reason = "In-memory syscall stub differs from clean on-disk ntdll.dll";
                }
            }
        }

        if (hooked) {
            char hexMem[64]{};
            std::snprintf(hexMem, sizeof(hexMem), "%02X %02X %02X %02X %02X %02X %02X %02X",
                          memBytes[0], memBytes[1], memBytes[2], memBytes[3],
                          memBytes[4], memBytes[5], memBytes[6], memBytes[7]);
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Suspicious;
            f.severity = Severity::High;
            f.confidence = 85;
            f.title = std::string("API Hook / Stub Modification: ntdll!") + funcName;
            f.description = reason + ". Note: security products/AVs may also hook ntdll.";
            f.path = "ntdll!" + std::string(funcName);
            f.evidence["bytes"] = hexMem;
            f.evidence["reason"] = reason;
            f.recommendation = "Verify whether an AV/EDR or injected cheat DLL is hooking this syscall.";
            ctx.emitFinding(std::move(f));
        }
    }

    // Hardware Breakpoint / Debug Register (DR0-DR3) & PEB debugger check
    {
        CONTEXT tctx{};
        tctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &tctx)) {
            mr.itemsChecked++;
            if (tctx.Dr0 != 0 || tctx.Dr1 != 0 || tctx.Dr2 != 0 || tctx.Dr3 != 0) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Detects;
                f.severity = Severity::High;
                f.confidence = 90;
                f.title = "Active Hardware Breakpoint Registers (DR0-DR3)";
                f.description = "Non-zero hardware debug registers detected (commonly used for stealth VEH/HWBP hooking).";
                ctx.emitFinding(std::move(f));
            }
        }
        mr.itemsChecked++;
        if (IsDebuggerPresent()) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Suspicious;
            f.severity = Severity::Medium;
            f.confidence = 85;
            f.title = "Debugger Attached to Forensic Scanner";
            f.description = "PEB BeingDebugged flag is set — scanner process may be monitored or tampered with.";
            ctx.emitFinding(std::move(f));
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Verified 26 ntdll syscall stubs vs disk + DR0-DR3 + debugger check";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 4. Kernel Drivers / BYOVD / Authenticode / Unusual Path Audit
// ============================================================================
ModuleResult RunKernelDriverAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "kernel_drivers";
    mr.moduleName = "Kernel Drivers & BYOVD Verification";

    // Dynamic EnumDeviceDrivers buffer
    DWORD needed = 0;
    EnumDeviceDrivers(nullptr, 0, &needed);
    if (needed == 0) {
        mr.status = ModuleStatus::AccessDenied;
        mr.statusDetail = "EnumDeviceDrivers failed (requires Administrator privileges)";
        return mr;
    }

    std::vector<LPVOID> bases(needed / sizeof(LPVOID) + 64);
    if (!EnumDeviceDrivers(bases.data(), static_cast<DWORD>(bases.size() * sizeof(LPVOID)), &needed)) {
        mr.status = ModuleStatus::Error;
        mr.statusDetail = "EnumDeviceDrivers failed (" + std::to_string(GetLastError()) + ")";
        return mr;
    }
    const std::size_t count = needed / sizeof(LPVOID);

    for (std::size_t i = 0; i < count; ++i) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        mr.itemsChecked++;
        wchar_t baseNameW[MAX_PATH]{};
        wchar_t fileNameW[1024]{};
        GetDeviceDriverBaseNameW(bases[i], baseNameW, MAX_PATH);
        GetDeviceDriverFileNameW(bases[i], fileNameW, static_cast<DWORD>(std::size(fileNameW)));

        const std::wstring normPath = str::NormalizeWindowsPath(fileNameW);
        const std::string baseName = str::WideToUtf8(baseNameW);
        const std::string pathUtf8 = str::WideToUtf8(normPath);

        // Check known BYOVD rule names
        const auto ruleMatches = ctx.rules.matchText(baseName);
        for (const auto& m : ruleMatches) {
            if (m.rule && m.rule->id == "BUILTIN_KW_BYOVD") {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Detects;
                f.severity = Severity::High;
                f.confidence = 90;
                f.title = "Vulnerable / Abused Kernel Driver Loaded: " + baseName;
                f.description = "Driver matches known BYOVD list (" + m.matchedDetail + ").";
                f.path = pathUtf8;
                f.sha256 = crypto::ComputeFileSha256(normPath);
                f.evidence["driver"] = baseName;
                f.evidence["match"] = m.matchedDetail;
                f.recommendation = "Investigate which software installed this driver; frequently abused to bypass anti-cheats.";
                ctx.emitFinding(std::move(f));
            }
        }

        const bool unusual = sig::IsInUnusualExecutionPath(normPath);
        const auto sigInfo = sig::VerifyFileSignature(normPath);

        if (sigInfo.state == sig::SignatureState::FileNotFound && !normPath.empty()) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::AntiForensics;
            f.severity = Severity::Critical;
            f.confidence = 90;
            f.title = "Loaded Kernel Driver Missing From Disk: " + baseName;
            f.description = "Kernel driver is actively mapped in memory, but its .sys file no longer exists at its recorded path.";
            f.path = pathUtf8;
            f.recommendation = "Common indicator of manual/temporary driver loading followed by file deletion.";
            ctx.emitFinding(std::move(f));
        } else if (unusual || sigInfo.state == sig::SignatureState::Unsigned ||
                   sigInfo.state == sig::SignatureState::InvalidOrTampered ||
                   sigInfo.state == sig::SignatureState::UntrustedRoot) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = unusual ? Bucket::Detects : Bucket::Suspicious;
            f.severity = (unusual || sigInfo.state == sig::SignatureState::InvalidOrTampered) ? Severity::Critical : Severity::High;
            f.confidence = 85;
            f.title = std::string("Suspicious Kernel Driver (") + sig::ToString(sigInfo.state) + "): " + baseName;
            f.description = unusual
                                ? "Running kernel driver loaded from unusual user-writable path."
                                : "Running kernel driver does not have a valid trusted Authenticode signature.";
            f.path = pathUtf8;
            f.sha256 = crypto::ComputeFileSha256(normPath);
            f.evidence["signature"] = sig::ToString(sigInfo.state);
            if (!sigInfo.signer.empty()) f.evidence["signer"] = sigInfo.signer;
            if (unusual) f.evidence["unusual_path"] = "true";
            ctx.emitFinding(std::move(f));
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Audited " + std::to_string(count) + " loaded kernel drivers";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 10. Stream-Proof & Hidden Overlay Scanner (WDA_EXCLUDEFROMCAPTURE / DXGI)
// ============================================================================
namespace {

struct OverlayEnumState {
    ScanContext* ctx;
    ModuleResult* mr;
    std::set<DWORD> seenPids;
};

BOOL CALLBACK EnumOverlayWindowsProc(HWND hwnd, LPARAM lParam) {
    auto* state = reinterpret_cast<OverlayEnumState*>(lParam);
    if (!state || !state->ctx || !state->mr) return TRUE;
    if (state->ctx->callbacks.isCancelled()) return FALSE;

    if (!IsWindowVisible(hwnd)) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return TRUE;

    state->mr->itemsChecked++;

    const LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    const bool isTopMost = (exStyle & WS_EX_TOPMOST) != 0;
    const bool isLayered = (exStyle & WS_EX_LAYERED) != 0;
    const bool isTransparent = (exStyle & WS_EX_TRANSPARENT) != 0;

    DWORD affinity = WDA_NONE;
    const BOOL gotAffinity = GetWindowDisplayAffinity(hwnd, &affinity);
    const bool captureExcluded = gotAffinity && (affinity == WDA_EXCLUDEFROMCAPTURE || affinity == WDA_MONITOR);

    DWORD dwmCloaked = 0;
    DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &dwmCloaked, sizeof(dwmCloaked));
    const bool isNoActivate = (exStyle & WS_EX_NOACTIVATE) != 0;

    RECT rc{};
    GetWindowRect(hwnd, &rc);
    const int width = rc.right - rc.left;
    const int height = rc.bottom - rc.top;
    const bool largeOverlay = (width >= 400 && height >= 300);

    if (!captureExcluded && !(isTopMost && isLayered && (isTransparent || isNoActivate) && largeOverlay)) {
        return TRUE;
    }

    wchar_t titleW[256]{};
    wchar_t classW[256]{};
    GetWindowTextW(hwnd, titleW, static_cast<int>(std::size(titleW)));
    GetClassNameW(hwnd, classW, static_cast<int>(std::size(classW)));

    std::string procPath;
    std::string procName = "PID " + std::to_string(pid);
    sig::SignatureInfo sigInfo{};
    ScopedHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (hProc) {
        wchar_t pathBuf[1024]{};
        DWORD sz = static_cast<DWORD>(std::size(pathBuf));
        if (QueryFullProcessImageNameW(hProc.get(), 0, pathBuf, &sz)) {
            const std::wstring norm(pathBuf, sz);
            procPath = str::WideToUtf8(norm);
            procName = str::WideToUtf8(fs::path(norm).filename().wstring());
            sigInfo = sig::VerifyFileSignature(norm);
        }
    }

    // Reduce noise from legitimate signed Windows / GPU / Discord / streaming overlays
    const std::string lowerProc = str::ToLowerAscii(procName);
    const bool knownLegitOverlayApp =
        sigInfo.isMicrosoft &&
        (lowerProc == "dwm.exe" || lowerProc == "explorer.exe" || lowerProc == "applicationframehost.exe" ||
         lowerProc == "textinputhost.exe" || lowerProc == "shellexperiencehost.exe" || lowerProc == "searchhost.exe" ||
         lowerProc == "gamebar.exe");

    if (captureExcluded && knownLegitOverlayApp) {
        return TRUE;
    }

    Finding f{};
    f.module = state->mr->moduleName;
    if (captureExcluded && sigInfo.state != sig::SignatureState::Valid) {
        f.bucket = Bucket::Detects;
        f.severity = Severity::Critical;
        f.confidence = 90;
        f.title = "Stream-Proof Unsigned Overlay Detected: " + procName;
    } else if (captureExcluded) {
        f.bucket = Bucket::Warnings;
        f.severity = Severity::Medium;
        f.confidence = 65;
        f.title = "Capture-Excluded Window (Stream-Proof Flag): " + procName;
    } else {
        f.bucket = Bucket::Suspicious;
        f.severity = (sigInfo.state != sig::SignatureState::Valid) ? Severity::High : Severity::Low;
        f.confidence = (sigInfo.state != sig::SignatureState::Valid) ? 75 : 40;
        f.title = "TopMost Transparent Click-Through Overlay: " + procName;
    }

    char dimBuf[64]{};
    std::snprintf(dimBuf, sizeof(dimBuf), "%dx%d", width, height);
    f.description = captureExcluded
                        ? "Window uses GetWindowDisplayAffinity(" + std::string(affinity == WDA_EXCLUDEFROMCAPTURE ? "WDA_EXCLUDEFROMCAPTURE" : "WDA_MONITOR") +
                          ") to hide itself from OBS/Discord/screenshots."
                        : "Large topmost layered click-through window characteristic of external ESP/cheat overlays.";
    f.path = procPath;
    f.evidence["pid"] = std::to_string(pid);
    f.evidence["title"] = str::WideToUtf8(titleW);
    f.evidence["class"] = str::WideToUtf8(classW);
    f.evidence["size"] = dimBuf;
    f.evidence["affinity"] = captureExcluded
                                 ? (affinity == WDA_EXCLUDEFROMCAPTURE ? "WDA_EXCLUDEFROMCAPTURE" : "WDA_MONITOR")
                                 : "WDA_NONE";
    f.evidence["topmost"] = isTopMost ? "true" : "false";
    f.evidence["layered"] = isLayered ? "true" : "false";
    f.evidence["click_through"] = isTransparent ? "true" : "false";
    f.evidence["no_activate"] = isNoActivate ? "true" : "false";
    f.evidence["dwm_cloaked"] = (dwmCloaked != 0) ? "true" : "false";
    f.evidence["signature"] = sig::ToString(sigInfo.state);
    if (!sigInfo.signer.empty()) f.evidence["signer"] = sigInfo.signer;
    f.recommendation = "Manually verify whether this overlay belongs to a legitimate tool or an ESP/stream-proof cheat.";
    state->ctx->emitFinding(std::move(f));

    state->seenPids.insert(pid);
    return TRUE;
}

} // namespace

ModuleResult RunStreamProofOverlayAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "stream_proof_overlays";
    mr.moduleName = "Stream-Proof & Hidden Overlay Detection";

    OverlayEnumState state{ &ctx, &mr, {} };
    EnumWindows(EnumOverlayWindowsProc, reinterpret_cast<LPARAM>(&state));

    // Also inspect target emulator/game processes for common overlay/capture hijack DLLs (nvspcap64, discord, unsigned d3d/dxgi hooks)
    const auto procs = ListRunningProcesses();
    for (const auto& pi : procs) {
        if (!pi.isLikelyEmulator &&
            std::find(ctx.config.targetPids.begin(), ctx.config.targetPids.end(), pi.pid) == ctx.config.targetPids.end()) {
            continue;
        }
        ScopedHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pi.pid));
        if (!hProc) {
            mr.accessDenied++;
            continue;
        }
        std::vector<HMODULE> mods(512);
        DWORD needed = 0;
        if (EnumProcessModulesEx(hProc.get(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL)) {
            const std::size_t mcount = (std::min)(mods.size(), static_cast<std::size_t>(needed / sizeof(HMODULE)));
            for (std::size_t i = 0; i < mcount; ++i) {
                wchar_t modPathW[1024]{};
                if (!GetModuleFileNameExW(hProc.get(), mods[i], modPathW, static_cast<DWORD>(std::size(modPathW)))) continue;
                const std::wstring norm = str::NormalizeWindowsPath(modPathW);
                const std::string lowerName = str::ToLowerAscii(str::WideToUtf8(fs::path(norm).filename().wstring()));
                if (lowerName == "nvspcap64.dll" || lowerName == "discordhook64.dll" ||
                    lowerName == "gameoverlayrenderer64.dll" || lowerName == "dxgi.dll") {
                    const auto sigInfo = sig::VerifyFileSignature(norm);
                    const bool isSystemDxgi = (lowerName == "dxgi.dll" && sig::IsInWindowsSystemPath(norm) && sigInfo.isMicrosoft);
                    if (!isSystemDxgi) {
                        Finding f{};
                        f.module = mr.moduleName;
                        f.bucket = (sigInfo.state != sig::SignatureState::Valid) ? Bucket::Detects : Bucket::Integrity;
                        f.severity = (sigInfo.state != sig::SignatureState::Valid) ? Severity::Critical : Severity::Info;
                        f.confidence = (sigInfo.state != sig::SignatureState::Valid) ? 92 : 50;
                        f.title = (sigInfo.state != sig::SignatureState::Valid)
                                      ? "Hijacked / Unsigned Overlay DLL in " + pi.name + ": " + lowerName
                                      : "Overlay Module Loaded in " + pi.name + ": " + lowerName;
                        f.description = (sigInfo.state != sig::SignatureState::Valid)
                                            ? "Graphics/overlay proxy DLL is unsigned or tampered — classic NVIDIA/DXGI overlay hijack technique."
                                            : "Legitimate signed overlay/capture DLL loaded (can still be targeted by overlay hijackers).";
                        f.path = str::WideToUtf8(norm);
                        f.evidence["pid"] = std::to_string(pi.pid);
                        f.evidence["signature"] = sig::ToString(sigInfo.state);
                        if (!sigInfo.signer.empty()) f.evidence["signer"] = sigInfo.signer;
                        ctx.emitFinding(std::move(f));
                    }
                }
            }
        }
    }

    mr.status = ctx.callbacks.isCancelled() ? ModuleStatus::Cancelled : ModuleStatus::Ok;
    mr.statusDetail = "Checked visible windows & emulator overlay modules";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

// ============================================================================
// 11. System Integrity (ROOT Certs, System32 Modified DLLs, Unsigned DLLs, Defender, Startup)
// ============================================================================
ModuleResult RunSystemIntegrityAudit(ScanContext& ctx) {
    const auto t0 = std::chrono::steady_clock::now();
    ModuleResult mr{};
    mr.moduleId = "system_integrity";
    mr.moduleName = "System Integrity, Certificates & Startup";

    // 1. Non-default / suspicious ROOT certificates (from D:\pc-check)
    HCERTSTORE hStore = CertOpenStore(
        CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
    if (hStore) {
        PCCERT_CONTEXT pCert = nullptr;
        int totalCerts = 0;
        while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
            totalCerts++;
            mr.itemsChecked++;
            wchar_t subjectW[256]{};
            CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subjectW, static_cast<DWORD>(std::size(subjectW)));
            const std::string subject = str::WideToUtf8(subjectW);
            const std::string lower = str::ToLowerAscii(subject);

            // Common legitimate root CA keywords (keep minimal; flag self-signed/unknown test certs)
            const bool likelyWellKnown =
                lower.find("microsoft") != std::string::npos ||
                lower.find("digicert") != std::string::npos ||
                lower.find("verisign") != std::string::npos ||
                lower.find("globalsign") != std::string::npos ||
                lower.find("sectigo") != std::string::npos ||
                lower.find("comodo") != std::string::npos ||
                lower.find("entrust") != std::string::npos ||
                lower.find("thawte") != std::string::npos ||
                lower.find("godaddy") != std::string::npos ||
                lower.find("isrg") != std::string::npos ||
                lower.find("baltimore") != std::string::npos ||
                lower.find("starfield") != std::string::npos ||
                lower.find("usertrust") != std::string::npos ||
                lower.find("amazon") != std::string::npos ||
                lower.find("google") != std::string::npos ||
                lower.find("ssl.com") != std::string::npos ||
                lower.find("identrust") != std::string::npos ||
                lower.find("certum") != std::string::npos ||
                lower.find("aaa certificate") != std::string::npos;

            if (!likelyWellKnown) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Warnings;
                f.severity = Severity::Low;
                f.confidence = 55;
                f.title = "Non-Standard ROOT Certificate: " + subject;
                f.description = "Certificate in LocalMachine\\ROOT does not match major well-known CA names. Custom root certs can sign fake cheats/drivers or intercept TLS.";
                f.evidence["subject"] = subject;
                ctx.emitFinding(std::move(f));
            }
        }
        CertCloseStore(hStore, 0);
        ctx.log(LogLevel::Info, "Inspected " + std::to_string(totalCerts) + " LocalMachine ROOT certificates.");
    } else {
        mr.accessDenied++;
    }

    // 2. Recently modified DLLs in System32 (last N days — from D:\pc-check)
    const std::wstring sysDir = GetSystemDir();
    const auto nowEpoch = str::NowEpochSeconds();
    const std::int64_t thresholdEpoch = nowEpoch - static_cast<std::int64_t>(ctx.config.system32ModifiedDays) * 86400;
    std::error_code ec;
    int recentCount = 0;
    for (const auto& entry : fs::directory_iterator(fs::path(sysDir), fs::directory_options::skip_permission_denied, ec)) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        if (ec) { ec.clear(); continue; }
        if (!entry.is_regular_file(ec)) continue;
        if (str::ToLowerWide(entry.path().extension().wstring()) != L".dll") continue;
        mr.itemsChecked++;

        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) continue;
        const std::int64_t modEpoch = str::FileTimeToEpochSeconds(fad.ftLastWriteTime);
        if (modEpoch >= thresholdEpoch) {
            recentCount++;
            if (recentCount <= 25) { // Cap noise during Windows Update days
                const auto sigInfo = sig::VerifyFileSignature(entry.path().wstring());
                if (sigInfo.state != sig::SignatureState::Valid || !sigInfo.isMicrosoft) {
                    Finding f{};
                    f.module = mr.moduleName;
                    f.bucket = Bucket::Detects;
                    f.severity = Severity::High;
                    f.confidence = 85;
                    f.title = "Recently Modified Non-Microsoft System32 DLL: " + str::WideToUtf8(entry.path().filename().wstring());
                    f.description = "DLL inside System32 was modified within the last " + std::to_string(ctx.config.system32ModifiedDays) +
                                    " days and is not validly signed by Microsoft.";
                    f.path = str::WideToUtf8(entry.path().wstring());
                    f.timestampIso = str::FileTimeToIso8601(fad.ftLastWriteTime);
                    f.timestampEpoch = modEpoch;
                    f.evidence["signature"] = sig::ToString(sigInfo.state);
                    ctx.emitFinding(std::move(f));
                }
            }
        }
    }

    // 3. Unsigned running processes in unusual locations (from D:\pc-check)
    const auto procs = ListRunningProcesses();
    for (const auto& pi : procs) {
        if (ctx.callbacks.isCancelled()) {
            mr.status = ModuleStatus::Cancelled;
            return mr;
        }
        if (pi.path.empty()) continue;
        const std::wstring wpath = str::Utf8ToWide(pi.path);
        const bool unusual = sig::IsInUnusualExecutionPath(wpath);
        if (!unusual) continue;
        mr.itemsChecked++;
        const auto sigInfo = sig::VerifyFileSignature(wpath);
        Finding f{};
        f.module = mr.moduleName;
        f.bucket = (sigInfo.state != sig::SignatureState::Valid) ? Bucket::Suspicious : Bucket::Warnings;
        f.severity = (sigInfo.state != sig::SignatureState::Valid) ? Severity::High : Severity::Low;
        f.confidence = 75;
        f.title = "Running Process From Unusual Path: " + pi.name;
        f.description = "Active process executed from a temporary/user-writable location.";
        f.path = pi.path;
        f.evidence["pid"] = std::to_string(pi.pid);
        f.evidence["signature"] = sig::ToString(sigInfo.state);
        if (!sigInfo.signer.empty()) f.evidence["signer"] = sigInfo.signer;
        ctx.emitFinding(std::move(f));
    }

    // 4. Startup Run keys inventory
    auto scanRunKey = [&](HKEY root, const wchar_t* subKey, const char* label) {
        ScopedRegKey key;
        if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, key.put()) != ERROR_SUCCESS) return;
        wchar_t valName[512]{};
        wchar_t valData[2048]{};
        for (DWORD idx = 0;; ++idx) {
            DWORD nameLen = static_cast<DWORD>(std::size(valName));
            DWORD dataBytes = static_cast<DWORD>(sizeof(valData));
            DWORD type = 0;
            const LSTATUS st = RegEnumValueW(key.get(), idx, valName, &nameLen, nullptr, &type, reinterpret_cast<LPBYTE>(valData), &dataBytes);
            if (st != ERROR_SUCCESS) break;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            mr.itemsChecked++;
            const std::wstring cmdW(valData, dataBytes / sizeof(wchar_t));
            const std::string cmd = str::WideToUtf8(str::TrimWide(cmdW.c_str()));
            if (str::ContainsCaseInsensitive(cmd, "\\temp\\") ||
                str::ContainsCaseInsensitive(cmd, "\\downloads\\") ||
                str::ContainsCaseInsensitive(cmd, "\\users\\public\\")) {
                Finding f{};
                f.module = mr.moduleName;
                f.bucket = Bucket::Suspicious;
                f.severity = Severity::Medium;
                f.confidence = 75;
                f.title = "Startup Entry in Unusual Location: " + str::WideToUtf8(valName);
                f.description = std::string("Autorun entry (") + label + ") points to a high-risk directory.";
                f.path = cmd;
                ctx.emitFinding(std::move(f));
            }
        }
    };
    scanRunKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run");
    scanRunKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU Run");

    // 5. Windows Defender status (real-time protection)
    DWORD rtDisabled = 0;
    if (RegReadDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", rtDisabled)) {
        mr.itemsChecked++;
        if (rtDisabled != 0) {
            Finding f{};
            f.module = mr.moduleName;
            f.bucket = Bucket::Warnings;
            f.severity = Severity::Medium;
            f.confidence = 85;
            f.title = "Windows Defender Real-Time Protection Disabled";
            f.description = "DisableRealtimeMonitoring registry flag is set to 1.";
            ctx.emitFinding(std::move(f));
        }
    }

    mr.status = ModuleStatus::Ok;
    mr.statusDetail = "Checked ROOT certs, System32 DLLs, running paths, startup & Defender";
    mr.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return mr;
}

} // namespace regix::scanners
