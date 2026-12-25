<div align="center">

<img src="app/assets/regix_icon.png" alt="REGIX Core Logo" width="108" height="108" />

# REGIX Core Forensic & Anti-Cheat Engine

**A high-precision, zero-dependency native C++20 Windows forensic auditing & anti-cheat engine with a modern frosted Bento GUI and headless CLI.**

*Built by **REGIX STUDIO** — strictly **read-only**, portable, and privacy-first.*

<p>
  <a href="https://github.com/jahid-ekbal/cpp-forensic-engine/stargazers">
    <img src="https://img.shields.io/github/stars/jahid-ekbal/cpp-forensic-engine?style=for-the-badge&color=d8fa3a&labelColor=10151e&logo=github" alt="GitHub Stars" />
  </a>
  <a href="https://github.com/jahid-ekbal/cpp-forensic-engine/network/members">
    <img src="https://img.shields.io/github/forks/jahid-ekbal/cpp-forensic-engine?style=for-the-badge&color=2bc468&labelColor=10151e&logo=github" alt="GitHub Forks" />
  </a>
  <a href="https://github.com/jahid-ekbal/cpp-forensic-engine/graphs/contributors">
    <img src="https://img.shields.io/github/contributors/jahid-ekbal/cpp-forensic-engine?style=for-the-badge&color=38bdf8&labelColor=10151e&logo=github" alt="Contributors" />
  </a>
  <a href="https://github.com/jahid-ekbal/cpp-forensic-engine/issues">
    <img src="https://img.shields.io/github/issues/jahid-ekbal/cpp-forensic-engine?style=for-the-badge&color=ff8c42&labelColor=10151e&logo=github" alt="Open Issues" />
  </a>
  <a href="https://github.com/jahid-ekbal/cpp-forensic-engine/releases">
    <img src="https://img.shields.io/github/v/release/jahid-ekbal/cpp-forensic-engine?include_prereleases&style=for-the-badge&color=ee5992&labelColor=10151e" alt="Latest Release" />
  </a>
</p>

<p>
  <img src="https://hits.sh/github.com/jahid-ekbal/cpp-forensic-engine.svg?style=flat-square&label=REPO%20VIEWS&color=2bc468&labelColor=10151e" alt="Repository Views" />
  <img src="https://img.shields.io/github/repo-size/jahid-ekbal/cpp-forensic-engine?style=flat-square&color=38bdf8&labelColor=10151e" alt="Repo Size" />
  <img src="https://img.shields.io/github/last-commit/jahid-ekbal/cpp-forensic-engine?style=flat-square&color=e0b136&labelColor=10151e" alt="Last Commit" />
  <img src="https://img.shields.io/badge/Language-C%2B%2B20-00599C?style=flat-square&labelColor=10151e" alt="C++20" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0078D4?style=flat-square&labelColor=10151e" alt="Windows x64" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20External%20DLLs-2ec4b6?style=flat-square&labelColor=10151e" alt="Zero Dependencies" />
  <img src="https://img.shields.io/github/license/jahid-ekbal/cpp-forensic-engine?style=flat-square&color=94a3b8&labelColor=10151e" alt="License" />
</p>

<p>
  <a href="#-screenshots">Screenshots</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-detection-modules">Modules</a> •
  <a href="#-download--install">Download</a> •
  <a href="#-building-from-source">Build</a> •
  <a href="#-contributing">Contribute</a> •
  <a href="ISSUES.md">Issues & Roadmap</a>
</p>

</div>

---

## 📸 Screenshots

> **Animated Light & Dark Themes** — featuring a custom **Motion-Primitives–inspired spring toggle** (sliding thumb, squash & stretch, morphing Sun ↔ Moon vector icon), smooth tab transitions, live radar sweep, and **1-second delayed rounded tooltips**.

| Light Mode (Frosted Bento) | Dark Mode (Obsidian Bento) |
| :---: | :---: |
| ![REGIX Light Mode Overview](docs/screenshots/light-overview.png) | ![REGIX Dark Mode Overview](docs/screenshots/dark-overview.png) |

| Findings Explorer & Actions | Modules Status & Timing | Settings & RAM-Only VT Key |
| :---: | :---: | :---: |
| ![Findings View](docs/screenshots/findings-light.png) | ![Modules View](docs/screenshots/modules-light.png) | ![Settings View](docs/screenshots/settings-dark.png) |

---

## ✨ Why REGIX Core v7.0?

- **Zero External Dependencies:** Compiled with static MSVC runtime (`/MT`). Runs natively on clean Windows 10 & Windows 11 x64 machines with **no VC++ Redistributable**, **no .NET**, **no Python**, and **no downloaded `sqlite3.exe`**.
- **Single-EXE Setup & Portable Mode:** Ships both as a standalone branded **`REGIX-Core-Setup-v7.0-x64.exe`** installer (with Start Menu/Desktop shortcuts & Windows Apps uninstaller) and a portable **`RegixScanner-v7.0-x64-portable.exe`**.
- **Strictly Read-Only & Privacy-First:** Never deletes, modifies, or quarantines user files. Includes an optional **Windows username masking toggle** (`<USER>`) for safe screenshare/report sharing.
- **Session / RAM-Only VirusTotal Key:** Enter your VirusTotal API key inside **Settings** (or via `REGIX_VT_API_KEY` in `--cli` mode). It is **never persisted to disk or registry** and is wiped using `SecureZeroMemory`.
- **No Fake / Mock Telemetry:** Every finding is backed by real Windows APIs (`VirtualQueryEx`, `NtQueryInformationThread`, `FSCTL_READ_USN_JOURNAL`, `EvtQuery`, `WinVerifyTrust`, `CryptCATAdmin*`, CNG SHA-256).

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph UI["Presentation Layer (app/)"]
        GUI["Dear ImGui + DirectX 11 Bento UI\nAnimated Light/Dark Toggle • Radar Sweep\n1s Delayed Rounded Tooltips"]
        CLI["Headless CLI (--cli)\nAutomation & CI Friendly"]
        RES["Embedded Assets (app.rc)\nregix.ico • Brand PNG • Telemetry 3D Art"]
    end

    subgraph CORE["Headless Forensic Core Library (core/)"]
        COMMON["common/\nRAII Handles • SecureString\nWinVerifyTrust + CatRoot Catalog"]
        CRYPTO["crypto/\nCNG SHA-256 • PE32/64 Bounds\nPackers • Macros • Ext Mismatch"]
        RULES["rules/\nCustom JSON & YARA-like Rules\n30+ BYOVD Signatures"]
        CLOUD["cloud/\nWinHTTP VirusTotal v3 Client\nRAM-Only Key • Cache • 4 req/min"]
        SCANNERS["scanners/ (14 Engines)\nMemory/VAD • Syscalls • Drivers • USN\nEvent Logs • Overlays • Registry • SQLite"]
        REPORT["timeline/ & export/\nVerdict • Risk/Cleaning Score\nHTML • JSON • CSV • TXT"]
    end

    GUI --> SCANNERS
    CLI --> SCANNERS
    RES --> GUI
    SCANNERS --> COMMON
    SCANNERS --> CRYPTO
    SCANNERS --> RULES
    SCANNERS --> CLOUD
    SCANNERS --> REPORT
```

### Forensic Scan Pipeline

```mermaid
flowchart LR
    A["1. Select Profile\nQuick / Full / Custom"] --> B["2. Async Worker\n14 Native Engines"]
    B --> C["3. Crypto & Rules\nSHA-256 + YARA-like"]
    C --> D["4. Optional VT v3\nRAM-Only Enrichment"]
    D --> E["5. Score & Verdict\nRisk • Cleaning • Timeline"]
    E --> F["6. Read-Only Export\nHTML • JSON • CSV • TXT"]
```

---

## 🛡️ Detection Modules (14 Engines)

| # | Module | Key Checks & Anti-Bypass Techniques |
| :-: | :--- | :--- |
| 1 | **Environment, Anti-VM & Uptime** | CPUID hypervisor bit, ACPI/BIOS/driver VM artifacts, **recent reboot detection (`< 60 min`)** |
| 2 | **Hardware DMA, VBS & HVCI** | HVCI, VBS, DMA policy, Secure Boot, `TESTSIGNING`, `DISABLE_INTEGRITY_CHECKS`, Kernel Debug, **`VulnerableDriverBlocklistEnable`** |
| 3 | **API Inline Hooks & Anti-Debug** | **26 critical `ntdll` syscall stubs** compared against clean on-disk `ntdll.dll`, x64 trampolines, **`DR0–DR3` hardware breakpoints**, PEB debugger check |
| 4 | **Kernel Drivers & BYOVD** | Dynamic `EnumDeviceDrivers`, Authenticode + **CatRoot catalog verification**, unusual path, missing-from-disk `.sys`, **30+ LOLDrivers/BYOVD signatures** |
| 5 | **Execution History & Anti-Forensics** | BAM (`FILETIME`), PCA Store/Persisted, Prefetch (wiped/duplicate), `ActivitiesCache`, `Amcache.hve`, `SRUDB.dat`, **ShimCache size check**, **stopped telemetry services (`EventLog`/`SysMain`/`DPS`/`PcaSvc`)**, executed-then-deleted & USB/archive/UNC runs |
| 6 | **NTFS USN Journal** | Native `FSCTL_QUERY_USN_JOURNAL` & `FSCTL_READ_USN_JOURNAL` (no `fsutil` shelling) — deleted/disabled/tiny journal & suspicious create/delete/rename tracking |
| 7 | **Event Logs & PowerShell** | Security `1102`, System `104`, Security `3079`, `7045`/`219`/`7000`/`7001` (missing `.sys`), CodeIntegrity `3004`/`3033`/`3077` (grouped), **PowerShell Script Block `4104`** bypass command scan |
| 8 | **Stream-Proof & Hidden Overlays** | `GetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`), **`DWMWA_CLOAKED`**, `WS_EX_TOPMOST`/`LAYERED`/`TRANSPARENT`/`NOACTIVATE`, overlay proxy DLL checks (`nvspcap64.dll`, `dxgi.dll`, Discord/Steam) |
| 9 | **Process Memory / VAD / Manual-Map** | Real `VirtualQueryEx` + `GetMappedFileNameW`, **`.text` Module Stomping diff**, **PEB-unlinked hidden DLL detection**, unbacked `MEM_PRIVATE` PE/RWX, `NtQueryInformationThread` rogue thread start addresses |
| 10 | **System Integrity & Certificates** | Non-standard `LocalMachine\ROOT` certs, recently modified non-Microsoft `System32` DLLs (catalog-verified!), unusual running process paths, Run autoruns, Defender status |
| 11 | **Registry Forensics & USB** | `RunMRU`, `TypedPaths`, `RecentDocs`, `AppSwitched`, `MuiCache`, `WinRAR`, `DirectInput`, `RADAR`, and `USBSTOR` inventory |
| 12 | **Multi-Drive PE, Packer & ADS** | Bounds-checked `MZ`+`PE\0\0`, UPX/VMProtect/Themida/MPRESS/ASPack, AutoHotkey/AutoIt/PyInstaller, **extension mismatch** (`.png`/`.txt` containing PE/ZIP/RAR), **NTFS Alternate Data Streams (ADS)**, custom rules & optional VT v3 |
| 13 | **Browser History *(Opt-In)*** | Chrome / Edge / Brave via **bundled native SQLite** on a safe temporary read-only copy |
| 14 | **ADB Emulator Check *(Opt-In)*** | Read-only `adb devices` check for running Android emulators |

---

## 📦 Download & Install

Grab the latest verified binaries from [**GitHub Releases**](https://github.com/jahid-ekbal/cpp-forensic-engine/releases):

| File | Description |
| :--- | :--- |
| **`REGIX-Core-Setup-v7.0-x64.exe`** | Single standalone zero-dependency Windows installer (Start Menu/Desktop shortcuts, Add/Remove Programs uninstaller) |
| **`RegixScanner-v7.0-x64-portable.exe`** | Single portable EXE — run anywhere without installing |
| **`SHA256SUMS.txt`** | Cryptographic checksums to verify integrity |

### Installer CLI Flags
```powershell
.\REGIX-Core-Setup-v7.0-x64.exe                 # Interactive Setup Wizard
.\REGIX-Core-Setup-v7.0-x64.exe --silent        # Silent install to Program Files
.\REGIX-Core-Setup-v7.0-x64.exe --uninstall     # Clean uninstall
.\REGIX-Core-Setup-v7.0-x64.exe --verify        # Verify embedded payload integrity
```

### Headless Scanner CLI (`--cli`)
```powershell
.\RegixScanner.exe --cli --full --mask-user --html report.html --json report.json
.\RegixScanner.exe --cli --help
```

*(Optionally set `$env:REGIX_VT_API_KEY` for session-only VirusTotal enrichment in CLI mode.)*

---

## 🛠️ Building from Source

**Requirements:** Windows 10/11 x64, Visual Studio 2022/2026 (MSVC C++20), CMake 3.20+. All dependencies (`Dear ImGui`, `nlohmann/json`, `SQLite amalgamation`) are vendored in `third_party/`.

```powershell
git clone https://github.com/jahid-ekbal/cpp-forensic-engine.git
cd cpp-forensic-engine

cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Outputs:
- `build\Release\RegixScanner.exe` — Portable GUI + `--cli` binary
- `build\Release\RegixSetup.exe` — Standalone self-contained installer
- `build\Release\regix_tests.exe` — Core unit test suite

---

## 🤝 Contributing

Contributions are **warmly welcome!** Whether you want to add new forensic parsers, expand LOLDrivers signatures, refine UI polish, or improve false-positive filtering — jump right in!

1. **Star the repo** ⭐ to support development and help others discover it.
2. Check [**ISSUES.md**](ISSUES.md) or the [GitHub Issues tab](https://github.com/jahid-ekbal/cpp-forensic-engine/issues) for `good first issue` and `help wanted` tasks.
3. Fork the repository and create a feature branch:
   ```powershell
   git checkout -b feat/your-improvement
   ```
4. Follow the engineering & verification rules in [**AGENTS.md**](AGENTS.md) (`Unicode`, `C++20`, `/W4 /permissive-`, **no hardcoded secrets**, **no fake/mock telemetry**, run `ctest`).
5. Open a Pull Request describing your changes and verification output.

### Contributors

<a href="https://github.com/jahid-ekbal/cpp-forensic-engine/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=jahid-ekbal/cpp-forensic-engine" alt="Contributors" />
</a>

---

## 📊 Star History

<a href="https://star-history.com/#jahid-ekbal/cpp-forensic-engine&Date">
  <img src="https://api.star-history.com/svg?repos=jahid-ekbal/cpp-forensic-engine&type=Date" alt="Star History Chart" width="680" />
</a>

---

## 🔒 Security & Disclaimer

- **Read-Only Guarantee:** REGIX Core is strictly defensive and read-only. It does not inject code, modify user files, kill processes, or alter registry keys (except the optional installer creating its own `Uninstall` entry).
- **Secrets Policy:** Never hardcode API keys or commit personal config files. VirusTotal keys are strictly volatile RAM-only.
- **Responsible Use:** Designed for authorized PC checks, anti-cheat auditing, and incident response on systems you own or have permission to inspect.
- **Found a vulnerability or bug?** Please open an issue following [ISSUES.md](ISSUES.md).

---

<div align="center">

Made with ❤️ by **REGIX STUDIO** — If REGIX Core helped you, please consider leaving a **⭐ Star**!

</div>
