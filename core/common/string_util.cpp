#include "core/common/string_util.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cwctype>
#include <vector>

namespace regix::str {

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::string ToLowerAscii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::wstring ToLowerWide(std::wstring_view input) {
    if (input.empty()) return {};
    std::wstring out(input.size(), L'\0');
    const int len = LCMapStringEx(
        LOCALE_NAME_INVARIANT,
        LCMAP_LOWERCASE,
        input.data(),
        static_cast<int>(input.size()),
        out.data(),
        static_cast<int>(out.size()),
        nullptr,
        nullptr,
        0);
    if (len <= 0) {
        for (std::size_t i = 0; i < input.size(); ++i) {
            out[i] = static_cast<wchar_t>(std::towlower(input[i]));
        }
        return out;
    }
    out.resize(static_cast<std::size_t>(len));
    return out;
}

bool ContainsCaseInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    return ToLowerAscii(haystack).find(ToLowerAscii(needle)) != std::string::npos;
}

bool ContainsCaseInsensitive(std::wstring_view haystack, std::wstring_view needle) {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    return ToLowerWide(haystack).find(ToLowerWide(needle)) != std::wstring::npos;
}

std::string Trim(std::string_view s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(start, end - start));
}

std::wstring TrimWide(std::wstring_view s) {
    std::size_t start = 0;
    while (start < s.size() && std::iswspace(s[start])) ++start;
    std::size_t end = s.size();
    while (end > start && std::iswspace(s[end - 1])) --end;
    return std::wstring(s.substr(start, end - start));
}

std::int64_t FileTimeToEpochSeconds(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100ns) return 0;
    return static_cast<std::int64_t>((uli.QuadPart - kEpochDiff100ns) / 10000000ULL);
}

std::string FileTimeToIso8601(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return {};
    SYSTEMTIME stUtc{};
    SYSTEMTIME stLocal{};
    if (!FileTimeToSystemTime(&ft, &stUtc)) return {};
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal)) {
        stLocal = stUtc;
    }
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  stLocal.wYear, stLocal.wMonth, stLocal.wDay,
                  stLocal.wHour, stLocal.wMinute, stLocal.wSecond);
    return std::string(buf);
}

std::int64_t NowEpochSeconds() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToEpochSeconds(ft);
}

std::string NowIso8601() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToIso8601(ft);
}

std::string FormatBytes(std::uint64_t bytes) {
    char buf[64]{};
    if (bytes >= (1ULL << 30)) {
        std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(bytes) / (1ULL << 30));
    } else if (bytes >= (1ULL << 20)) {
        std::snprintf(buf, sizeof(buf), "%.2f MB", static_cast<double>(bytes) / (1ULL << 20));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    }
    return std::string(buf);
}

std::string FormatDurationMs(std::uint64_t ms) {
    char buf[64]{};
    if (ms >= 60000ULL) {
        const auto m = ms / 60000ULL;
        const auto s = (ms % 60000ULL) / 1000ULL;
        std::snprintf(buf, sizeof(buf), "%llum %llus", static_cast<unsigned long long>(m), static_cast<unsigned long long>(s));
    } else if (ms >= 1000ULL) {
        std::snprintf(buf, sizeof(buf), "%.2fs", static_cast<double>(ms) / 1000.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llums", static_cast<unsigned long long>(ms));
    }
    return std::string(buf);
}

std::string FormatUptime(std::uint64_t seconds) {
    const auto days = seconds / 86400ULL;
    const auto hours = (seconds % 86400ULL) / 3600ULL;
    const auto mins = (seconds % 3600ULL) / 60ULL;
    char buf[64]{};
    if (days > 0) {
        std::snprintf(buf, sizeof(buf), "%llud %lluh %llum",
                      static_cast<unsigned long long>(days),
                      static_cast<unsigned long long>(hours),
                      static_cast<unsigned long long>(mins));
    } else if (hours > 0) {
        std::snprintf(buf, sizeof(buf), "%lluh %llum",
                      static_cast<unsigned long long>(hours),
                      static_cast<unsigned long long>(mins));
    } else {
        std::snprintf(buf, sizeof(buf), "%llum %llus",
                      static_cast<unsigned long long>(mins),
                      static_cast<unsigned long long>(seconds % 60ULL));
    }
    return std::string(buf);
}

std::string CurrentWindowsUsername() {
    wchar_t buf[256]{};
    DWORD len = static_cast<DWORD>(std::size(buf));
    if (GetUserNameW(buf, &len) && len > 0) {
        return WideToUtf8(std::wstring_view(buf, len > 0 ? len - 1 : 0));
    }
    return {};
}

std::string MaskUsername(std::string_view text, std::string_view username) {
    if (text.empty() || username.empty()) return std::string(text);
    std::string out(text);
    const std::string lowerUser = ToLowerAscii(username);
    std::string lowerOut = ToLowerAscii(out);

    const std::string token = "users\\";
    std::size_t pos = 0;
    while ((pos = lowerOut.find(token, pos)) != std::string::npos) {
        const std::size_t nameStart = pos + token.size();
        const std::size_t nameEnd = lowerOut.find_first_of("\\/", nameStart);
        const std::size_t sliceLen = (nameEnd == std::string::npos) ? (lowerOut.size() - nameStart) : (nameEnd - nameStart);
        if (sliceLen == lowerUser.size() && lowerOut.compare(nameStart, sliceLen, lowerUser) == 0) {
            out.replace(nameStart, sliceLen, "<USER>");
            lowerOut.replace(nameStart, sliceLen, "<user>");
            pos = nameStart + 6;
            continue;
        }
        pos = nameStart;
    }
    return out;
}

std::string EscapeHtml(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 16);
    for (char c : text) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string EscapeCsv(std::string_view text) {
    bool needsQuote = false;
    for (char c : text) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') {
            needsQuote = true;
            break;
        }
    }
    if (!needsQuote) return std::string(text);
    std::string out;
    out.reserve(text.size() + 4);
    out.push_back('"');
    for (char c : text) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::wstring NormalizeWindowsPath(std::wstring_view rawPath) {
    std::wstring s = TrimWide(rawPath);
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    if (s.rfind(L"\\??\\", 0) == 0) {
        s = s.substr(4);
    }
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        s = s.substr(4);
    }
    if (s.rfind(L"\\SystemRoot\\", 0) == 0 || s.rfind(L"\\systemroot\\", 0) == 0) {
        wchar_t winDir[MAX_PATH]{};
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
            s = std::wstring(winDir) + s.substr(11);
        }
    } else if (s.rfind(L"system32\\", 0) == 0 || s.rfind(L"System32\\", 0) == 0) {
        wchar_t winDir[MAX_PATH]{};
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
            s = std::wstring(winDir) + L"\\" + s;
        }
    } else if (s.rfind(L"\\Device\\", 0) == 0) {
        wchar_t drives[512]{};
        const DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives)), drives);
        if (len > 0 && len < std::size(drives)) {
            for (const wchar_t* d = drives; *d; d += wcslen(d) + 1) {
                wchar_t dosDrive[3] = { d[0], L':', L'\0' };
                wchar_t deviceName[MAX_PATH]{};
                if (QueryDosDeviceW(dosDrive, deviceName, MAX_PATH) > 0) {
                    const std::wstring devPrefix(deviceName);
                    if (s.size() >= devPrefix.size() &&
                        _wcsnicmp(s.c_str(), devPrefix.c_str(), devPrefix.size()) == 0) {
                        s = std::wstring(dosDrive) + s.substr(devPrefix.size());
                        break;
                    }
                }
            }
        }
    }
    if (s.find(L'%') != std::wstring::npos) {
        wchar_t expanded[1024]{};
        if (ExpandEnvironmentStringsW(s.c_str(), expanded, static_cast<DWORD>(std::size(expanded))) > 0) {
            s = expanded;
        }
    }
    return s;
}

} // namespace regix::str
