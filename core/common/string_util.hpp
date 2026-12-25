#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace regix::str {

std::string WideToUtf8(std::wstring_view wide);
std::wstring Utf8ToWide(std::string_view utf8);

std::string ToLowerAscii(std::string_view input);
std::wstring ToLowerWide(std::wstring_view input);

bool ContainsCaseInsensitive(std::string_view haystack, std::string_view needle);
bool ContainsCaseInsensitive(std::wstring_view haystack, std::wstring_view needle);

std::string Trim(std::string_view s);
std::wstring TrimWide(std::wstring_view s);

std::string FileTimeToIso8601(const FILETIME& ft);
std::int64_t FileTimeToEpochSeconds(const FILETIME& ft);
std::int64_t NowEpochSeconds();
std::string NowIso8601();

std::string FormatBytes(std::uint64_t bytes);
std::string FormatDurationMs(std::uint64_t ms);
std::string FormatUptime(std::uint64_t seconds);

std::string CurrentWindowsUsername();
std::string MaskUsername(std::string_view text, std::string_view username);
std::string EscapeHtml(std::string_view text);
std::string EscapeCsv(std::string_view text);

// Converts NT device path (\Device\HarddiskVolume3\...) to DOS path (C:\...) when possible.
std::wstring NormalizeWindowsPath(std::wstring_view rawPath);

} // namespace regix::str
