# ISSUES.md — Defect Log, Known Limitations & Contributor Roadmap

This file tracks all resolved baseline audit issues, current known platform notes, and open enhancement ideas for **REGIX Core Forensic & Anti-Cheat Engine v7.0**.

> Want to contribute? Pick any item tagged `good first issue` or `help wanted`, read [AGENTS.md](AGENTS.md), and submit a Pull Request!

---

## ✅ Resolved Baseline Audit Defects (Fixed in v7.0)

| # | Severity | Original Issue | Resolution in v7.0 |
| :-: | :--- | :--- | :--- |
| 1 | **CRITICAL** | Hardcoded VirusTotal API key committed to source control | Removed completely. API key is now **session / RAM-only** via GUI Settings or `REGIX_VT_API_KEY` env var and wiped with `SecureZeroMemory`. |
| 2 | **CRITICAL** | Broken VT bypass logic silently dropping every flagged file | Rewritten with `WinHTTP` client, real `nlohmann/json` parser, in-memory cache, 4 req/min rate limiter, and explicit `CloudStatus` states. Findings are **never** dropped. |
| 3 | **CRITICAL** | `CharacterSet` mismatch (`MultiByte` vs `Unicode`) breaking `Release\|x64` | Standardized all targets (`CMakeLists.txt` & `.vcxproj`) to `Unicode`, `C++20`, `/W4`, `/permissive-`, static `/MT` runtime. |
| 4 | **HIGH** | Hardcoded mock/fake VAD output in `AuditTargetProcessVAD()` | Replaced with real `OpenProcess` + `VirtualQueryEx` + `GetMappedFileNameW` + `NtQueryInformationThread` + `.text` Module Stomping + PEB-unlinking checks. |
| 5 | **HIGH** | Naive `std::string::find("\"malicious\":")` JSON parsing | Replaced with `nlohmann/json` parsing and explicit HTTP status handling (`200`, `401/403`, `404`, `429`, network errors). |
| 6 | **MEDIUM** | Single-byte `NtOpenProcess` hook check | Expanded to **26 critical `ntdll` syscalls** compared against clean on-disk `ntdll.dll`, x64 absolute trampolines, `DR0–DR3` debug registers, and PEB debugger check. |
| 7 | **MEDIUM** | DMA/HVCI falsely reporting "Secure" when key absent | Reports explicit status for HVCI, VBS, DMA policy, Secure Boot, `TESTSIGNING`, `DISABLE_INTEGRITY_CHECKS`, Kernel Debug, and `VulnerableDriverBlocklistEnable`. |
| 8 | **MEDIUM** | Kernel driver scan checked only 3 substrings with fixed array | Dynamic `EnumDeviceDrivers` buffer, **30+ LOLDrivers/BYOVD signatures**, unusual-path check, missing-from-disk check, and full Authenticode + CatRoot catalog verification. |
| 9 | **MEDIUM** | BAM/PCA scan ignored PCA, timestamps, and flagged `regedit.exe` | Parses BAM `FILETIME` timestamps, PCA Store/Persisted, Prefetch (wiped/duplicate), ShimCache, `Amcache.hve`, `SRUDB.dat`, stopped forensic services, with signed-Windows false-positive filtering. |
| 10 | **MEDIUM** | Storage scanner checked only `MZ` header, ANSI paths, `wincrypt.h`/`WinINet`, synchronous | Uses Unicode paths, CNG (`bcrypt.h`) SHA-256, fast 6-byte magic pre-check, bounds-checked `MZ`+`PE\0\0`, packers/macros/extension mismatch/ADS, async worker thread with cancellation. |
| 11 | **LOW** | Undefined behavior in `std::tolower(char)`, missing RAII, no UAC manifest, no exports | Fixed `unsigned char` casts, added full RAII wrappers, embedded UAC `requireAdministrator` manifest, added HTML/JSON/CSV/TXT read-only exporters & username masking. |
| 12 | **HIGH** | *(Caught during real-PC UI test)* System32 catalog-signed Microsoft DLLs flagged as unsigned | Added native Windows `CatRoot` catalog verification (`CryptCATAdmin*` + `WTD_CHOICE_CATALOG`). |
| 13 | **MEDIUM** | *(Caught during real-PC UI test)* Event ID `3089` companion events spammed Findings | Filtered to actual integrity violations (`3004`, `3033`, `3077`) and grouped counts. |
| 14 | **MEDIUM** | *(Caught during real-PC UI test)* Non-admin run misreported `Prefetch`/`Amcache` as wiped | Reports explicit `accessDenied` counts when not elevated. |

---

## ℹ️ Known Platform Notes

- **Administrator Privileges Required for Full Coverage:** Running without elevation cleanly reports `ACCESS_DENIED` on NTFS USN Journal (`FSCTL_*`), Security Event Log (`1102`/`3079`), `Prefetch`, `Amcache.hve`, and protected process memory. The release binaries include a `requireAdministrator` UAC manifest.
- **Android Emulator JIT Memory:** Emulators (BlueStacks, LDPlayer, etc.) legitimately allocate large `MEM_PRIVATE` `RWX` regions for JIT translation. REGIX tags these as `LOW` / heuristic confidence instead of critical detections so reviewers avoid false positives.
- **Previous Git History Secret Notice:** Commit history prior to v7.0 contained an exposed VirusTotal API key (removed from `HEAD` and working tree). The repository owner should revoke/regenerate that key on VirusTotal if not already rotated.
- **Unsigned Release Binaries:** Self-built/un-EV-signed executables may trigger Windows SmartScreen warnings on first launch until code-signed with a trusted certificate.

---

## 🚧 Open Enhancements & Contributor Roadmap

### `good first issue`
- [ ] **#1 — Expanded YARA-like Rule Packs:** Add curated community JSON/YARA rule templates inside `rules/` for common macro/autoclicker/loader signatures.
- [ ] **#2 — Unit Tests for Exporters & Report Builder:** Add automated tests verifying JSON schema validity, HTML escaping, username masking edge cases, and Verdict/Cleaning Score thresholds.
- [ ] **#3 — Keyboard Shortcuts in GUI:** Add `Ctrl+1..7` tab switching, `Ctrl+F` focus search in Findings, and `F5` process refresh.

### `help wanted`
- [ ] **#4 — Recycle Bin `$I*` Metadata Parser:** Decode original deleted file path and deletion timestamp from `\$Recycle.Bin\<SID>\$I*` headers natively.
- [ ] **#5 — Native SRUM / ESE Database Parsing:** Read `SRUDB.dat` safely (copied read-only) via Windows `esent.dll` to recover 30-day application execution/network usage.
- [ ] **#6 — Cross-Process Open Handle Detection:** Use `NtQuerySystemInformation(SystemHandleInformation)` to detect external processes holding `PROCESS_VM_READ`/`PROCESS_VM_WRITE` handles to the target game/emulator.
- [ ] **#7 — Automated GitHub Actions CI & Release Workflow:** Compile `CMake` Release x64, run `ctest`, package `REGIX-Core-Setup` + `portable.exe` + `SHA256SUMS.txt` on version tags.

### `enhancement`
- [ ] **#8 — Live LOLDrivers SHA-256 Database Import:** Allow importing official `loldrivers.io` JSON hash feeds offline into `RuleEngine`.
- [ ] **#9 — Localization (English / Bengali):** Optional language switcher in Settings for UI labels and automated report summaries.
- [ ] **#10 — Firefox Browser History Support:** Extend opt-in native SQLite scanner to `places.sqlite` (read-only temp copy).

---

## 🐛 Bug Report Template

When opening an issue on [GitHub Issues](https://github.com/jahid-ekbal/cpp-forensic-engine/issues/new), please include:

```markdown
**REGIX Version:** v7.0 (Setup / Portable / CLI)
**Windows Version & Build:** (e.g., Windows 11 24H2 Build 26100)
**Privilege Level:** Administrator / Standard
**Module Affected:** (e.g., Memory/VAD, USN Journal, Event Logs, UI)

**Steps to Reproduce:**
1. ...
2. ...

**Expected Behavior:**
...

**Actual Behavior / Log Snippet / Screenshot:**
...
```

## 💡 Feature Request Template

```markdown
**Proposed Feature / Detection Vector:**
...

**Why It Helps (Forensic / Anti-Cheat / UX Value):**
...

**Implementation Notes / References:**
...
```
