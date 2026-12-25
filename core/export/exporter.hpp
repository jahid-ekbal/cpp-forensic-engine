#pragma once

#include "core/common/types.hpp"

#include <string>

namespace regix::exporter {

bool ExportJson(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError = nullptr);
bool ExportCsv(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError = nullptr);
bool ExportTxt(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError = nullptr);
bool ExportHtml(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError = nullptr);

} // namespace regix::exporter
