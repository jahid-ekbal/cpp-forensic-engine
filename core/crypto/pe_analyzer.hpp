#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace regix::pe {

struct PeAnalysisResult {
    bool isValidPe = false;
    bool is64Bit = false;
    bool isDll = false;
    bool isDotNet = false;
    bool isPacked = false;
    bool hasHighEntropySection = false;
    bool hasAutoHotkeyMarker = false;
    bool hasAutoItMarker = false;
    bool hasPyInstallerMarker = false;
    bool extensionMismatch = false;
    bool isArchiveDisguised = false;
    double maxSectionEntropy = 0.0;
    std::string detectedPacker;
    std::string actualFileKind;
    std::vector<std::string> sectionNames;
};

double ComputeShannonEntropy(const std::uint8_t* data, std::size_t size);
PeAnalysisResult AnalyzePeBuffer(const std::uint8_t* data, std::size_t size, const std::wstring& fileName);
PeAnalysisResult AnalyzePeFile(const std::wstring& filePath, std::uint64_t maxInspectBytes = 20ULL * 1024 * 1024);

bool IsExecutableExtension(const std::wstring& extLower);
bool IsDisguiseCandidateExtension(const std::wstring& extLower);

} // namespace regix::pe
