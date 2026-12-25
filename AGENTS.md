# AGENTS.md — REGIX Core Forensic & Anti-Cheat Engine

This document defines the architecture, nature, coding standards, known defects, and mandatory engineering workflow for AI agents working in this repository (`cpp-forensic-engine` / `RegixScanner`).

---

## 1. Application Nature & Identity

- **Brand:** REGIX STUDIO
- **Product:** REGIX Core Forensic & Anti-Cheat Engine (currently v6.5)
- **Language / Standard:** Native C++20 (MSVC, Windows 10 / 11, x64 primary)
- **Domain:** Local Windows forensic auditing, anti-cheat verification, execution artifact inspection, memory anomaly detection, kernel driver auditing, and optional cloud threat intelligence (VirusTotal API v3).
- **Privilege Level:** Requires Administrator privileges for kernel driver enumeration, BAM/registry forensic hives, VBS/DMA checks, and cross-process memory inspection.

---

## 2. Current Codebase Snapshot & Known Defects

Current structure: single-file prototype (`RegixScanner/RegixScanner.cpp`, ~520 lines) with Visual Studio solution `RegixScanner.slnx` and project `RegixScanner/RegixScanner.vcxproj`.

### Critical Issues Identified (Baseline Audit)

| # | Severity | Location | Issue |
|---|----------|----------|-------|
| 1 | **CRITICAL** | `RegixScanner.cpp:32` | Hardcoded VirusTotal API key committed to source control (must be removed immediately and rotated by owner). |
| 2 | **CRITICAL** | `RegixScanner.cpp:87, 361` | Broken VT bypass logic: `CloudScanHashLookup` returns `false` when the hardcoded key matches or on any failure/unknown hash, while `DeepScanFile` checks against `"YOUR_VIRUSTOTAL_API_KEY_HERE"` and executes `if (!CloudScanHashLookup(hash)) continue;` — silently dropping **every** detected file. |
| 3 | **CRITICAL** | `RegixScanner.vcxproj` | CharacterSet mismatch: `Debug\|x64` is `MultiByte`, while `Release\|x64`, `Debug\|Win32`, and `Release\|Win32` are `Unicode`. `std::string name = pe32.szExeFile;` fails to compile under `Unicode`. |
| 4 | **HIGH** | `RegixScanner.cpp:293-336` | `AuditTargetProcessVAD()` prints hardcoded mock/fake VAD output (`0x0000022789690000`, `3600 KB`, `RWX`, `85%`) whenever a process name contains `hd-player` or `android`. No actual `OpenProcess` / `VirtualQueryEx` scan is performed. |
| 5 | **HIGH** | `RegixScanner.cpp:114-121` | Cloud VT response is parsed with naive `std::string::find("\"malicious\":")` instead of a real JSON parser. No HTTP status handling (404 unknown, 429 rate-limit, 401 invalid key, network error). |
| 6 | **MEDIUM** | `RegixScanner.cpp:194-216` | `AuditMemoryAPIHooks()` only checks byte 0 of `ntdll!NtOpenProcess` for `0xE9`/`0xFF`. Misses x64 absolute trampolines (`mov rax, addr; jmp rax`) and all other critical syscalls. |
| 7 | **MEDIUM** | `RegixScanner.cpp:164-189` | `AuditHardwareBusDMA()` only reads `HVCI\Enabled`. If the registry value is absent, it falsely reports "Secure". |
| 8 | **MEDIUM** | `RegixScanner.cpp:221-255` | `AuditKernelSystemDrivers()` only checks 3 substrings (`gdrv`, `capcom`, `prochack`) with a fixed 1024-entry array and no signature/hash verification. |
| 9 | **MEDIUM** | `RegixScanner.cpp:260-288` | `AuditWindowsForensicLogs()` mentions "BAM & PCA" but only enumerates BAM, ignores execution FILETIME timestamps, and flags legitimate tools like `regedit.exe`. |
| 10 | **MEDIUM** | `RegixScanner.cpp:341-409` | `DeepScanFile()` only checks `MZ` header (not full PE signature), skips paths outside `Users\`, uses ANSI `path().string()` (throws on Unicode paths), uses deprecated `wincrypt.h` and `WinINet`, lacks caching/rate-limiting, and runs synchronously on the main thread. |
| 11 | **LOW** | `RegixScanner.cpp` | `std::tolower` called directly on `char` (UB for negative signed chars; must cast to `unsigned char`). Unused `WideToString()` helper. No RAII wrappers for Windows `HANDLE`/`HKEY`/`HINTERNET`. No structured finding model, report export, or UAC manifest. |

---

## 3. Architectural Principles & Target Patterns

1. **Core / UI Separation**
   - Keep all forensic, memory, registry, hashing, driver, and cloud-intel logic inside a dedicated headless core engine (`core/` or static library) with **zero UI dependencies** (no `std::cout`, no `SetConsoleTextAttribute`, no Win32 window handles inside scanners).
   - Emit structured findings (`Finding` struct: id, category, severity, confidence/score, title, description, path/target, sha256, timestamp, evidence metadata, cloud status, recommended action) and progress/log callbacks.
2. **Unicode-First on Windows**
   - Build all configurations (`Debug`/`Release`, `x64`) consistently with `Unicode`.
   - Use wide (`-W`) Windows APIs and `std::filesystem::path` natively. Convert to UTF-8 only at serialization boundaries (JSON, UI rendering, HTTP).
3. **No Fake / Mock Telemetry in Production**
   - Never print or emit hardcoded addresses, sizes, scores, or fake "verified" statuses.
   - If a check cannot run (access denied, insufficient privilege, unsupported OS, API unavailable, offline), report an explicit status (`SKIPPED`, `ERROR`, `ACCESS_DENIED`, `UNAVAILABLE`, `UNKNOWN`) instead of silently treating it as "CLEAN" or "SECURE".
4. **Secure Credential & Secret Handling**
   - **Never** hardcode API keys, tokens, or secrets in source files, comments, defaults, or tests.
   - Never commit user configuration files containing keys.
   - Load/save user-supplied VirusTotal (and any future provider) API keys securely per user (DPAPI or Windows Credential Manager, as finalized in Design Decisions below).
5. **Safe Resource & Concurrency Management**
   - Use RAII wrappers (`unique_ptr` with custom deleters or small scoped handle structs) for `HANDLE`, `HKEY`, `HINTERNET`, `BCRYPT_ALG_HANDLE`, `BCRYPT_HASH_HANDLE`, and `SC_HANDLE`.
   - Run all scanning and network I/O asynchronously on worker threads with cooperative cancellation (`std::stop_token` or `std::atomic<bool>`) so the UI never freezes.
   - Never silently swallow exceptions with empty `catch (...) {}`; record contextual diagnostic errors while keeping directory traversal resilient to expected permission errors.
6. **Modern Windows Crypto & Networking**
   - Prefer CNG (`bcrypt.h`) for SHA-256 hashing over deprecated `wincrypt.h`.
   - Prefer `WinHTTP` (or explicitly configured HTTP client with TLS + timeouts) over legacy `WinINet`.
   - Always use a real JSON parser for API responses and handle HTTP status codes (`200`, `401`, `403`, `404`, `429`, `5xx`) explicitly.
7. **Character Safety & Correctness**
   - Cast `char` to `unsigned char` before calling `<cctype>` helpers (`std::tolower`, etc.) or use Unicode-aware case-folding APIs (`CompareStringOrdinal` / `LCMapStringEx`).
   - Validate all buffer sizes, file read results, `tellg()` results, and PE header bounds (`e_lfanew` within file size) before dereferencing or parsing.
8. **False-Positive Discipline**
   - Treat heuristics (VM detection, keyword-only matches, HVCI disabled) separately from confirmed malicious evidence.
   - Distinguish severity levels cleanly: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
   - Never treat an unreachable/rate-limited/unknown VirusTotal lookup as "clean".

---

## 4. Mandatory AI Engineering & Build Verification Rules

Every AI agent modifying this repository **MUST** follow this strict execution loop:

### Rule A — Check Every Logic Path First
Before writing or updating code, audit:
1. All entry points, branches, and error paths.
2. Every Windows API return value, `GetLastError()` condition, and privilege requirement.
3. Null/empty/overflow/encoding edge cases (Unicode paths, zero-byte files, huge files, missing registry keys, offline network, invalid API key, rate limits).
4. Interaction with other modules (finding counts, severity rollups, cancellation, UI thread safety).

### Rule B — Fix Errors One by One (Sequential Root-Cause Loop)
When errors, warnings, or logic bugs are discovered:
1. Maintain an ordered list of issues (critical → high → medium → low).
2. Fix **one concrete root cause at a time**.
3. Re-check affected logic and run an incremental compile/verification check immediately after each fix.
4. Do **not** mask errors with dummy return values, disabled warnings, empty `catch (...) {}`, or silent fallbacks.
5. Repeat until **all** identified logic issues, compiler errors, and actionable warnings are resolved.

### Rule C — No Final Build Until Logic Is Finalized & Clean
A **final/release build** is strictly **PROHIBITED** until ALL of the following gates pass:
1. All design requirements and module logic are finalized and agreed upon (no unresolved placeholders, TODO stubs, or hardcoded mock output).
2. Consistent build configuration across all target configs (Unicode, C++20, warning level, runtime library, UAC manifest).
3. Clean incremental build succeeds with **0 errors** (and zero newly introduced warnings at `/W4` or agreed level).
4. Every module's logic has been traced/tested against both normal and failure cases (e.g., invalid/empty API key, non-admin run, missing registry keys, unreadable files, cancellation mid-scan).
5. Security check confirms **zero** hardcoded secrets or committed credentials.
6. Only **after** gates 1–5 pass may the agent run the final Release build and package/deliver the executable.

### Rule D — Transparency & Verification
- Never claim a bug is fixed or a build succeeds without actually running the build/verification command and reading its output.
- If a check fails or cannot be executed in the current environment, state it clearly and stop before declaring completion.
- Keep `README.md` and `AGENTS.md` synchronized with actual implemented behavior (do not document unimplemented features as working).

---

## 5. Living Design Decisions Log

> This section is updated step-by-step as design decisions are finalized with the project owner.

- **Status:** Discovery Complete — All Q1–Q8 decisions finalized. Ready for phased implementation following Section 4 rules.
- **UI Framework / Target:** Dear ImGui + DirectX 11 (Native C++, single portable x64 `.exe`, headless core engine separated from UI layer). *(Note: Confirmed from user's speech-to-text reply; re-verify if user clarifies otherwise.)*
- **Modules to Keep / Upgrade / Remove:** Keep and upgrade **all 8 existing modules** to real, production-grade logic (Anti-VM/Sandbox, Hardware DMA/HVCI, API Inline Hooks, Kernel Drivers/BYOVD, Windows Forensic Logs BAM+PCA, Real VAD/Memory Scanner, Multi-Drive PE Scanner, VirusTotal Cloud Hash Lookup via GUI-configured API key). Also integrate methods found in `D:\pc-check` and research advanced Windows PC-check techniques (USN Journal tampering, Event Log clearing, manual mapping/unbacked memory, direct syscall artifacts, stream-proof/hidden overlays, etc.).
- **D:\pc-check Inventory Analyzed:**
  - `karrnal driver service check.txt`: System Event IDs (`7045`, `219`, `7000`, `7001`), deleted/missing `.sys` driver files referenced in events, Authenticode verification + unusual path checks (`\Temp\`, `\AppData\`, `\Downloads\`, `\Users\Public\`) for running drivers & processes, `Microsoft-Windows-CodeIntegrity/Operational` events.
  - `normal ck methaod.txt`: Read-only OS integrity (`sfc /verifyonly`, `DISM /CheckHealth`), startup inventory, full driver inventory, recent critical system events (7d), Defender status & threat detections.
  - `pc ck.txt` & `regedit cmd.txt`: BAM, AppCompat/PCA Store & Persisted, unsigned DLLs (on-disk & loaded in processes), recently modified DLLs in `System32` (7d), USN Journal query/read (native `FSCTL_*` instead of shelling `fsutil`), suspicious non-default ROOT certificates, Recycle Bin metadata, USB/Volume history (`USBSTOR`, `MountedDevices`, `VolumeInfoCache`), Explorer MRU/RunMRU/TypedPaths/RecentDocs/MuiCache/AppSwitched/WinRAR history/DirectInput/RADAR. *(Exclude live `GetAsyncKeyState` key-viewer snippet — not forensic and triggers AV heuristics.)*
  - `web history check.txt` & `web panel detection.txt`: Chromium browser History SQLite inspection (safe temp copy; prefer bundled native SQLite over downloading `sqlite3.exe` from the internet).
  - `local host web history.txt`: Empty file (0 bytes).
- **New Capabilities Selected (Q3):**
  1. Native C++ USN Journal tampering/deletion check + file create/delete/rename history (`FSCTL_QUERY_USN_JOURNAL`, `FSCTL_READ_USN_JOURNAL`).
  2. Windows Event Log tampering/clearing & driver/CI events (`1102`, `104`, `3079`, `7045`, `219`, `7000`, `7001`, `Microsoft-Windows-CodeIntegrity/Operational`).
  3. Missing/deleted `.sys` kernel driver checks + Authenticode signature & unusual-path checks for all running drivers and processes.
  4. Stream-proof & hidden overlay detection (`GetWindowDisplayAffinity` / `WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`, `WS_EX_TOPMOST` + `WS_EX_LAYERED` + `WS_EX_TRANSPARENT`, DXGI/NVIDIA overlay hook checks).
  5. Manual mapping & unbacked executable memory scanner (`VirtualQueryEx`, `MEM_PRIVATE` RWX/RX, PE header in private memory, `NtQueryInformationThread` start address outside loaded modules, direct syscall stub integrity checks).
  6. Registry & execution forensics (`D:\pc-check` MRU/RunMRU/TypedPaths/RecentDocs/MuiCache/AppSwitched/WinRAR/DirectInput/RADAR, Prefetch, Amcache, ShimCache/AppCompatCache, SRUM, USB/Volume history).
  7. System integrity & certificates (non-default ROOT certs, recently modified `System32` DLLs, unsigned loaded DLLs, Defender status & startup inventory).
  8. Optional Browser History & Web-Panel scanner (Chromium/Chrome/Edge/Brave via bundled native SQLite on safe temp copy, opt-in toggle — never download external `sqlite3.exe`).
  - *Explicitly excluded:* Live `GetAsyncKeyState` key-press/beep snippet from `pc ck.txt`.
- **External Benchmark Research (`kellerzz`, `anticheat.ac`):**
  - `github.com/kellerzz` (`KellerSS-Android`): Automated Android/Termux bypass scanner — OS info, game installation check, **recent reboot/uptime check** (< 60 min), residual trace aggregation.
  - `anticheat.ac` (Ocean Anti-Cheat): Categorized verdicts (*Legit / Suspicious / Cheating*), **Detects / Warnings / Suspicious / Anti-Forensics / Integrity** buckets, **Cleaning Score**, chronological **Run History Timeline**, **extension mismatch** detection, **duplicate Prefetch**, disabled `ActivitiesCache`, **packer/protector detection** (UPX, VMProtect, Themida), AutoHotkey/AutoIt macro check, executed-then-deleted/modified detection, **run from RAR/ZIP/USB/network share**, Defender/AV log correlation, unknown-binary VT ranking, **custom YARA/string/hash rules**, and automated summary opinion.
  - `anticheat.ac/docs/api/mcp` (Ocean MCP): Streamable HTTP + OAuth 2.1 MCP endpoint exposing scan reports/risk scores to AI agents.
  - *Selection status (Q4 finalized):*
    - Include: Structured verdicts/categories (`Detects` / `Warnings` / `Suspicious` / `Anti-Forensics` → `Legit` / `Suspicious` / `Cheating`), Cleaning Score + Run History Timeline, File Extension Mismatch check, Packer/Protector/Macro detection (UPX, VMProtect, Themida, AutoHotkey, AutoIt, .NET loaders), Anti-Forensic traces (executed-then-deleted/modified, run from RAR/ZIP/USB/network share, duplicate Prefetch, disabled `ActivitiesCache`), Recent Reboot/Uptime check (< 60 min) + Defender threat log correlation, Custom Rule Engine (strings, SHA-256 hashes, YARA-style signatures), Automated plain-language Report Summary, and Optional ADB Emulator Check (basic checks on running Android emulator).
    - Exclude: Local MCP / external API server (keep app focused as a self-contained local desktop tool).
- **VirusTotal API Key Storage & Cloud Policy:** **Session / RAM-only** (never persisted to disk/registry; safe for portable/shared PC checks). Zero memory (`SecureZeroMemory`) on clear/exit. Use `WinHTTP` with timeouts, real JSON parser, in-memory SHA-256 result cache, free-tier rate-limit guard (4 req/min), and explicit status states (`MALICIOUS`, `CLEAN`, `UNKNOWN_404`, `RATE_LIMITED_429`, `INVALID_KEY_401`, `OFFLINE_ERROR`, `SKIPPED_NO_KEY`). Never drop flagged files when cloud lookup is unavailable or unknown.
- **Reporting, Export & Actions:** Strictly **read-only** forensic actions (no delete/quarantine buttons). Support interactive dark-theme HTML export (search/filter/verdict/timeline), structured JSON export, CSV/TXT export, one-click SHA-256 copy, one-click open VirusTotal URL in browser, one-click "Open File Location" in Explorer, and optional Windows username masking toggle for screenshare/sharing privacy.
- **Scan Scope, Threading & False-Positive Rules:** Scan profiles (`Quick Scan`, `Full Forensic Scan`, `Custom Modules` via GUI checkboxes). Auto-detect emulators (`HD-Player`, etc.) plus manual running-process picker in GUI. Multi-threaded async worker with cooperative Stop/Cancel & live progress bar. False-positive filter recognizing genuine signed Windows system files (e.g., `regedit.exe` in `System32`/`Windows`) and valid Microsoft signatures (while still flagging hijacked/misplaced/unsigned copies). Expand PE scan scope across fixed drives (`Users\`, `ProgramData\`, `Temp\`, `Downloads\`, non-system root folders) with full `MZ`+`PE\0\0` validation and safe size bounds. Always report scan duration, files scanned, and explicit skipped/access-denied counts.
- **Build System, Theme, UAC & Packaging:** Modern dark cyber/security dashboard theme (sidebar navigation, verdict cards, color-coded severity badges, searchable/filterable tables). Auto-elevate via UAC `requireAdministrator` manifest. Single portable static-linked x64 `.exe` (no external VC++ runtime DLL dependency where supported). Upgrade existing Visual Studio `.slnx`/`.vcxproj` to consistent `Unicode` + `C++20` + `/W4` across all configs, **and** add a `CMakeLists.txt` build configuration. Support optional `--cli` flag for headless terminal/automation execution. Include a core unit test suite covering SHA-256 hashing, PE header & extension-mismatch parser, JSON parser, and custom rule matching.
- **Bug-Fix Scope & Priorities:** Fix **all** baseline defects listed in Section 2 sequentially (CRITICAL → HIGH → MEDIUM → LOW) before enabling any final Release build.

---

## 6. Target Repository Architecture

```text
cpp-forensic-engine/
├── AGENTS.md                  # Rules, architecture, and finalized decisions
├── CMakeLists.txt             # CMake build (core lib, GUI/CLI app, unit tests)
├── RegixScanner.slnx          # Upgraded Visual Studio solution (Unicode, C++20, /W4)
├── core/                      # Headless forensic core library (zero UI dependencies)
│   ├── common/                # RAII Win32 handles, UTF-8/UTF-16 helpers, logger, Finding model
│   ├── crypto/                # CNG (bcrypt.h) SHA-256, PE header/signature/packer/extension checks
│   ├── cloud/                 # WinHTTP VirusTotal v3 client (RAM-only key, JSON parser, cache, 429 limiter)
│   ├── rules/                 # Custom string/hash/YARA-style rule engine & false-positive filter
│   ├── scanners/              # All forensic, memory, driver, overlay, USN, event-log, registry, browser, ADB modules
│   ├── timeline/              # Chronological Run History Timeline, Cleaning Score, Verdict & Summary builder
│   └── export/                # Read-only HTML (dark interactive), JSON, CSV, TXT exporters (with username masking)
├── app/
│   ├── main.cpp               # Entry point (GUI default, --cli headless mode)
│   ├── app.manifest           # UAC requireAdministrator + DPI awareness
│   ├── ui/                    # Dear ImGui + DirectX 11 dashboard, settings, process picker, live log, tables
│   └── cli/                   # Headless console runner sharing core/
├── tests/                     # Unit tests (SHA-256, PE parser, extension mismatch, JSON parser, rule engine)
└── third_party/               # Vendored dependencies (Dear ImGui, JSON library, SQLite amalgamation)
```

---

## 7. Phased Implementation Roadmap (Strict Gate Per Phase)

1. **Phase 0 — Hygiene & Security:** Remove hardcoded VT API key from `RegixScanner.cpp` (remind owner to revoke/rotate exposed key on VirusTotal). Standardize VS project configurations to `Unicode`, `C++20`, `/W4`.
2. **Phase 1 — Core Foundation & Unit Tests:** Create `core/common`, `Finding` / `Verdict` / `Category` models, RAII handle wrappers, CNG SHA-256, full `MZ`+`PE\0\0` validator, extension-mismatch checker, JSON parser, custom rule engine, and initial unit tests. Build and pass tests before Phase 2.
3. **Phase 2 — Cloud Threat Intel (Session-Only):** Implement `WinHTTP` VirusTotal v3 client with RAM-only key (`SecureZeroMemory` on clear/exit), in-memory cache, 4 req/min rate limiter, explicit HTTP status mapping, and zero silent file-drops.
4. **Phase 3 — Upgrade Existing Modules (1–7):** Replace mock `AuditTargetProcessVAD` with real `VirtualQueryEx` + `NtQueryInformationThread` scanner; upgrade Anti-VM, DMA/HVCI/IOMMU, multi-API Hook + clean-disk stub verification, Driver/BYOVD + Authenticode, BAM+PCA+timestamps, and multi-drive PE scanner with false-positive filtering.
5. **Phase 4 — New `D:\pc-check` & Benchmark Modules:** Add native USN Journal reader/tampering detector, Windows Event Log clearing/driver/CodeIntegrity inspector, missing `.sys` driver detector, stream-proof/hidden overlay scanner (`WDA_EXCLUDEFROMCAPTURE`, layered/topmost, DXGI/NVIDIA hooks), Registry/Prefetch/Amcache/ShimCache/SRUM/USB artifacts, packer/macro detector, anti-forensic trace detector (RAR/ZIP/USB/run-then-delete/duplicate Prefetch/disabled `ActivitiesCache`), uptime/reboot check, non-default ROOT certs & System32 modified DLL check, Defender correlation, optional native SQLite browser history scanner, and optional ADB emulator check.
6. **Phase 5 — Timeline, Cleaning Score, Summary & Exporters:** Implement chronological Run History Timeline, Cleaning Score, automated plain-language summary, read-only HTML/JSON/CSV/TXT exporters, and username masking toggle.
7. **Phase 6 — Dear ImGui + DirectX 11 GUI & `--cli` Mode:** Build async worker controller (Start/Stop/Cancel, live progress), dark cyber dashboard, module checkboxes, Quick/Full/Custom profiles, process picker, RAM-only VT key panel, searchable tables, one-click Copy SHA-256 / Open VT / Open Explorer, and `--cli` mode.
8. **Phase 7 — Final Logic Audit, Sequential Error-Fix Loop & Release Build:** Verify every module's success & failure paths, pass all unit tests, confirm zero secrets in repo, fix every compiler error/warning one by one, and only then produce the final static-linked portable x64 Release build and update `README.md`.
- **Bug-Fix Scope & Priorities:** _Pending_
- **New Capabilities:** _Pending_
- **VirusTotal API Key Storage & Cloud Policy:** _Pending_
- **Reporting & Export Formats:** _Pending_
- **Build System, Theme, UAC & Packaging:** _Pending_
