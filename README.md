# REGIX Core Forensic & Anti-Cheat Engine v7.0

![C++](https://img.shields.io/badge/Language-C%2B%2B20-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-lightgrey.svg)
![UI](https://img.shields.io/badge/UI-Dear%20ImGui%20%2B%20DirectX%2011-00b4d8.svg)
![Mode](https://img.shields.io/badge/Mode-Read--Only%20Forensic-2ec4b6.svg)

A native C++20 Windows forensic auditing and anti-cheat inspection tool built by **REGIX STUDIO**. Features a headless `core/` forensic library separated from a modern dark **Dear ImGui + DirectX 11** desktop dashboard and an optional `--cli` headless runner. All forensic actions are strictly **read-only** (no file deletion or quarantine).

---

## Key Capabilities

- **Structured Verdicts & Scores:** Buckets findings into `Detects`, `Anti-Forensics`, `Suspicious`, `Warnings`, and `Integrity` with an overall verdict (`LEGIT` / `SUSPICIOUS` / `CHEATING`), **Risk Score**, **Cleaning Score**, chronological **Run History Timeline**, and automated summary narrative.
- **Environment, Anti-VM & Uptime:** Detects VirtualBox/VMware/QEMU/Hyper-V indicators and flags recent reboots (`< 60 min` uptime).
- **Hardware DMA, VBS & HVCI:** Audits HVCI, VBS, DMA policy, Secure Boot, `TESTSIGNING`, and integrity-check boot flags.
- **API Hook & Syscall Stub Integrity:** Checks 12 critical `ntdll.dll` syscalls against trampoline patterns **and** a clean on-disk `ntdll.dll` copy.
- **Kernel Drivers & BYOVD:** Dynamic driver enumeration with Authenticode signature verification, unusual-path detection, missing-from-disk detection, and known BYOVD rules.
- **Execution Forensics & Anti-Forensics:** BAM (with `FILETIME` timestamps), PCA Store/Persisted, Prefetch (including wiped/duplicate detection), disabled `ActivitiesCache`, `Amcache.hve`, `SRUDB.dat`, executed-then-deleted traces, and run-from-archive/USB/UNC checks.
- **Native NTFS USN Journal:** Uses `FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL` directly (no `fsutil` shelling) to detect disabled/deleted/tiny journals and suspicious file activity.
- **Windows Event Logs:** Queries Security `1102`, System `104`, Security `3079`, `7045`/`219`/`7000`/`7001` (with missing `.sys` checks), and `Microsoft-Windows-CodeIntegrity/Operational`.
- **Stream-Proof & Hidden Overlays:** Enumerates visible windows checking `GetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`), large topmost layered click-through overlays, and overlay proxy DLLs (`nvspcap64.dll`, `dxgi.dll`, etc.).
- **Real Process Memory / VAD / Manual-Map:** Uses `VirtualQueryEx`, `GetMappedFileNameW`, and `NtQueryInformationThread` to inspect unbacked `MEM_PRIVATE` executable pages, embedded PE headers, unsigned DLLs, and rogue thread start addresses.
- **System Integrity, Certs & Registry/USB:** Audits non-standard `LocalMachine\ROOT` certificates, recently modified non-Microsoft `System32` DLLs, startup entries, Defender real-time monitoring, `RunMRU`/`TypedPaths`/`RecentDocs`/`MuiCache`/`AppSwitched`/`WinRAR`/`DirectInput`/`RADAR`, and `USBSTOR`.
- **Multi-Drive PE, Packer, Macro & Rule Engine:** Full `MZ` + bounds-checked `PE\0\0` validation, UPX/VMProtect/Themida/MPRESS/ASPack detection, AutoHotkey/AutoIt/PyInstaller markers, disguised file extension mismatch detection, false-positive filtering for signed Windows binaries, and custom JSON / YARA-like rules.
- **Opt-In Modules:** Native SQLite Chromium history scanner (Chrome/Edge/Brave on a temporary read-only copy, never downloads external tools) and read-only ADB emulator check.
- **Session / RAM-Only VirusTotal v3:** Enter your VirusTotal API key in **Settings & VT Key** (or `REGIX_VT_API_KEY` env var in `--cli` mode). It is **never** written to disk or registry and is wiped with `SecureZeroMemory`. Includes JSON parsing, caching, 4 req/min rate-limiting, and explicit HTTP status reporting.
- **Read-Only Reporting & Actions:** Interactive dark **HTML** export, **JSON**, **CSV**, **TXT**, optional Windows username masking (`<USER>`), one-click Copy SHA-256, Open VirusTotal URL, and Open File Location in Explorer.

---

## Building (CMake + MSVC x64)

Requires Visual Studio 2022/2026 (MSVC C++20) and CMake 3.20+. Dependencies are vendored in `third_party/`.

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Output executable: `build\Release\RegixScanner.exe` (single static-linked portable x64 binary with embedded UAC `requireAdministrator` manifest).

## Headless CLI Usage

```powershell
.\RegixScanner.exe --cli --full --mask-user --html report.html --json report.json
```

Run `.\RegixScanner.exe --cli --help` for all options.
