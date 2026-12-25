#include "core/crypto/pe_analyzer.hpp"
#include "core/common/raii.hpp"
#include "core/common/string_util.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <filesystem>

namespace fs = std::filesystem;

namespace regix::pe {

namespace {

bool ContainsBytes(const std::uint8_t* haystack, std::size_t hayLen, const char* needle) {
    const std::size_t needleLen = std::strlen(needle);
    if (needleLen == 0 || hayLen < needleLen) return false;
    const auto* end = haystack + hayLen;
    const auto* it = std::search(haystack, end, needle, needle + needleLen);
    return it != end;
}

bool HasMagic(const std::uint8_t* data, std::size_t size, const std::uint8_t* magic, std::size_t magicLen) {
    return size >= magicLen && std::memcmp(data, magic, magicLen) == 0;
}

} // namespace

double ComputeShannonEntropy(const std::uint8_t* data, std::size_t size) {
    if (!data || size == 0) return 0.0;
    std::array<std::uint64_t, 256> freq{};
    for (std::size_t i = 0; i < size; ++i) {
        freq[data[i]]++;
    }
    const double dSize = static_cast<double>(size);
    double entropy = 0.0;
    for (std::uint64_t count : freq) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) / dSize;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool IsExecutableExtension(const std::wstring& extLower) {
    static constexpr std::array<std::wstring_view, 9> kExecExts = {
        L".exe", L".dll", L".sys", L".scr", L".cpl", L".ocx", L".drv", L".efi", L".pyd"
    };
    for (auto e : kExecExts) {
        if (extLower == e) return true;
    }
    return false;
}

bool IsDisguiseCandidateExtension(const std::wstring& extLower) {
    static constexpr std::array<std::wstring_view, 18> kNonExec = {
        L".txt", L".log", L".png", L".jpg", L".jpeg", L".bmp", L".gif", L".webp",
        L".pdf", L".doc", L".docx", L".cfg", L".ini", L".json", L".xml", L".mp3",
        L".wav", L".bak"
    };
    for (auto e : kNonExec) {
        if (extLower == e) return true;
    }
    return false;
}

PeAnalysisResult AnalyzePeBuffer(const std::uint8_t* data, std::size_t size, const std::wstring& fileName) {
    PeAnalysisResult res{};
    if (!data || size < 64) return res;

    const fs::path p(fileName);
    const std::wstring extLower = str::ToLowerWide(p.extension().wstring());

    // Archive magic check (ZIP / RAR) for disguised non-archive files
    static constexpr std::uint8_t kZipMagic[] = { 'P', 'K', 0x03, 0x04 };
    static constexpr std::uint8_t kRarMagic[] = { 'R', 'a', 'r', '!', 0x1A, 0x07 };
    if ((HasMagic(data, size, kZipMagic, sizeof(kZipMagic)) || HasMagic(data, size, kRarMagic, sizeof(kRarMagic)))) {
        res.actualFileKind = HasMagic(data, size, kZipMagic, sizeof(kZipMagic)) ? "ZIP" : "RAR";
        if (extLower == L".png" || extLower == L".jpg" || extLower == L".jpeg" ||
            extLower == L".txt" || extLower == L".log" || extLower == L".mp3" ||
            extLower == L".pdf" || extLower == L".ini" || extLower == L".cfg") {
            res.isArchiveDisguised = true;
            res.extensionMismatch = true;
        }
    }

    // Strict MZ + bounds-checked e_lfanew + PE\0\0 validation
    if (size < sizeof(IMAGE_DOS_HEADER)) return res;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return res;

    if (dos.e_lfanew < 0) return res;
    const std::size_t peOffset = static_cast<std::size_t>(dos.e_lfanew);
    if (peOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > size) return res;

    DWORD peSig = 0;
    std::memcpy(&peSig, data + peOffset, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) return res;

    IMAGE_FILE_HEADER fileHeader{};
    std::memcpy(&fileHeader, data + peOffset + sizeof(DWORD), sizeof(fileHeader));

    const std::size_t optOffset = peOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (optOffset + fileHeader.SizeOfOptionalHeader > size || fileHeader.SizeOfOptionalHeader < sizeof(WORD)) {
        return res;
    }

    WORD optMagic = 0;
    std::memcpy(&optMagic, data + optOffset, sizeof(optMagic));

    IMAGE_DATA_DIRECTORY comDir{};
    if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && fileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32)) {
        IMAGE_OPTIONAL_HEADER32 opt32{};
        std::memcpy(&opt32, data + optOffset, sizeof(opt32));
        res.is64Bit = false;
        comDir = opt32.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && fileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER64)) {
        IMAGE_OPTIONAL_HEADER64 opt64{};
        std::memcpy(&opt64, data + optOffset, sizeof(opt64));
        res.is64Bit = true;
        comDir = opt64.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    } else {
        return res;
    }

    res.isValidPe = true;
    res.isDll = (fileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    res.actualFileKind = res.isDll ? "PE_DLL" : "PE_EXE";
    res.isDotNet = (comDir.VirtualAddress != 0 && comDir.Size != 0);

    // Extension mismatch: real PE disguised with non-executable extension
    if (!extLower.empty() && !IsExecutableExtension(extLower) && IsDisguiseCandidateExtension(extLower)) {
        res.extensionMismatch = true;
    }

    // Parse section headers safely
    const std::size_t secTableOffset = optOffset + fileHeader.SizeOfOptionalHeader;
    const std::uint16_t numSections = fileHeader.NumberOfSections;
    if (numSections > 0 && numSections <= 96 &&
        secTableOffset + static_cast<std::size_t>(numSections) * sizeof(IMAGE_SECTION_HEADER) <= size) {
        for (std::uint16_t i = 0; i < numSections; ++i) {
            IMAGE_SECTION_HEADER sec{};
            std::memcpy(&sec, data + secTableOffset + static_cast<std::size_t>(i) * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
            char rawName[9]{};
            std::memcpy(rawName, sec.Name, 8);
            const std::string name(rawName);
            const std::string lower = str::ToLowerAscii(name);
            res.sectionNames.push_back(name);

            if (lower.find("upx") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "UPX";
            } else if (lower.find(".vmp") != std::string::npos || lower.find("vmp0") != std::string::npos || lower.find("vmp1") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "VMProtect";
            } else if (lower.find("themida") != std::string::npos || lower.find(".winlic") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "Themida/WinLicense";
            } else if (lower.find(".mpress") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "MPRESS";
            } else if (lower.find(".enigma") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "Enigma Protector";
            } else if (lower.find(".aspack") != std::string::npos) {
                res.isPacked = true;
                res.detectedPacker = "ASPack";
            }

            if (sec.SizeOfRawData >= 4096 &&
                static_cast<std::size_t>(sec.PointerToRawData) < size) {
                const std::size_t avail = size - static_cast<std::size_t>(sec.PointerToRawData);
                const std::size_t sampleLen = (std::min)({ static_cast<std::size_t>(sec.SizeOfRawData), avail, static_cast<std::size_t>(256 * 1024) });
                const double ent = ComputeShannonEntropy(data + sec.PointerToRawData, sampleLen);
                if (ent > res.maxSectionEntropy) res.maxSectionEntropy = ent;
                if (ent >= 7.35) {
                    res.hasHighEntropySection = true;
                }
            }
        }
    }

    // Macro / scripting packager markers (scan capped to 4 MB slice to stay fast)
    const std::size_t markerCap = (std::min)(size, static_cast<std::size_t>(4 * 1024 * 1024));
    if (ContainsBytes(data, markerCap, ">AUTOHOTKEY SCRIPT<") || ContainsBytes(data, markerCap, "AutoHotkeyGUI")) {
        res.hasAutoHotkeyMarker = true;
    }
    if (ContainsBytes(data, markerCap, "AU3!EA06") || ContainsBytes(data, markerCap, "AutoIt v3")) {
        res.hasAutoItMarker = true;
    }
    if (ContainsBytes(data, markerCap, "PyInstaller") || ContainsBytes(data, markerCap, "MEI\x0c\x0b\x0a\x0b\x0e")) {
        res.hasPyInstallerMarker = true;
    }

    return res;
}

PeAnalysisResult AnalyzePeFile(const std::wstring& filePath, std::uint64_t maxInspectBytes) {
    PeAnalysisResult empty{};
    ScopedHandle hFile(CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (!hFile) return empty;

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile.get(), &fileSize) || fileSize.QuadPart <= 0) {
        return empty;
    }

    // Fast magic pre-check: avoid allocating multi-MB buffer for regular images/documents
    std::uint8_t magic[6]{};
    DWORD magicRead = 0;
    if (!ReadFile(hFile.get(), magic, sizeof(magic), &magicRead, nullptr) || magicRead < 4) {
        return empty;
    }
    const bool maybePe = (magic[0] == 'M' && magic[1] == 'Z');
    const bool maybeZip = (magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04);
    const bool maybeRar = (magicRead >= 6 && magic[0] == 'R' && magic[1] == 'a' && magic[2] == 'r' &&
                           magic[3] == '!' && magic[4] == 0x1A && magic[5] == 0x07);
    if (!maybePe && !maybeZip && !maybeRar) {
        return empty;
    }

    LARGE_INTEGER seekZero{};
    if (!SetFilePointerEx(hFile.get(), seekZero, nullptr, FILE_BEGIN)) {
        return empty;
    }

    const std::size_t readLen = static_cast<std::size_t>(
        (std::min)(static_cast<std::uint64_t>(fileSize.QuadPart), maxInspectBytes));
    // Read up to 4 MB for fast header/packer check, or full capped buffer if smaller
    const std::size_t boundedRead = (std::min)(readLen, static_cast<std::size_t>(4 * 1024 * 1024));
    std::vector<std::uint8_t> buf(boundedRead);
    DWORD bytesRead = 0;
    if (!ReadFile(hFile.get(), buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) || bytesRead < 64) {
        return empty;
    }
    buf.resize(bytesRead);
    return AnalyzePeBuffer(buf.data(), buf.size(), filePath);
}

} // namespace regix::pe
