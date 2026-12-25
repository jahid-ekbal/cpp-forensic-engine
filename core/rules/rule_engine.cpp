#include "core/rules/rule_engine.hpp"
#include "core/common/string_util.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <fstream>
#include <sstream>

namespace regix::rules {

namespace {

Severity ParseSeverity(const std::string& s) {
    const std::string l = str::ToLowerAscii(s);
    if (l == "critical") return Severity::Critical;
    if (l == "high") return Severity::High;
    if (l == "medium") return Severity::Medium;
    if (l == "low") return Severity::Low;
    return Severity::Info;
}

Bucket ParseBucket(const std::string& s) {
    const std::string l = str::ToLowerAscii(s);
    if (l == "detects" || l == "detect") return Bucket::Detects;
    if (l == "anti-forensics" || l == "antiforensics") return Bucket::AntiForensics;
    if (l == "suspicious") return Bucket::Suspicious;
    if (l == "warnings" || l == "warning") return Bucket::Warnings;
    return Bucket::Integrity;
}

bool BufferContainsAsciiCaseInsensitive(const std::uint8_t* data, std::size_t size, const std::string& pattern) {
    if (pattern.empty() || size < pattern.size()) return false;
    const auto lowerPat = str::ToLowerAscii(pattern);
    const std::size_t patLen = lowerPat.size();
    for (std::size_t i = 0; i + patLen <= size; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < patLen; ++j) {
            const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(data[i + j])));
            if (c != lowerPat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

bool BufferContainsWideCaseInsensitive(const std::uint8_t* data, std::size_t size, const std::string& pattern) {
    const std::size_t byteLen = pattern.size() * 2;
    if (pattern.empty() || size < byteLen) return false;
    const auto lowerPat = str::ToLowerAscii(pattern);
    for (std::size_t i = 0; i + byteLen <= size; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < lowerPat.size(); ++j) {
            if (data[i + j * 2 + 1] != 0) {
                ok = false;
                break;
            }
            const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(data[i + j * 2])));
            if (c != lowerPat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

} // namespace

RuleEngine::RuleEngine() {
    loadDefaults();
}

void RuleEngine::loadDefaults() {
    rules_.clear();

    // High-confidence cheat / bypass keyword rules (NOTE: legitimate 'regedit.exe' is excluded via false-positive filter)
    rules_.push_back({
        "BUILTIN_KW_CHEAT_LOADER",
        "Suspicious Cheat/Bypass Keyword",
        "Filename or execution artifact matches known game-cheat or anti-cheat bypass terminology.",
        RuleType::Keyword,
        Bucket::Suspicious,
        Severity::Medium,
        { "aimbot", "wallhack", "triggerbot", "spoofer", "hwid_spoofer", "injector", "cheatengine",
          "processhacker", "kdmapper", "drvmap", "xenos", "extremeinjector", "anticheat_bypass",
          "eac_bypass", "vanguard_bypass", "recoil_macro", "norecoil", "silentaim", "esp_overlay" },
        false
    });

    rules_.push_back({
        "BUILTIN_KW_CLEANER",
        "Anti-Forensic Cleaner Utility",
        "Matches known trace-cleaner or evidence-wiping utility naming.",
        RuleType::Keyword,
        Bucket::AntiForensics,
        Severity::High,
        { "usn_cleaner", "event_cleaner", "prefetch_cleaner", "log_wiper", "clean_traces",
          "ccleaner", "bleachbit", "privazer", "sdelete", "eraser" },
        false
    });

    // Expanded LOLDrivers / BYOVD abused kernel driver names (paired with signature/path checks)
    rules_.push_back({
        "BUILTIN_KW_BYOVD",
        "Known Vulnerable Driver Name (BYOVD)",
        "Matches driver commonly abused for Bring Your Own Vulnerable Driver attacks.",
        RuleType::Keyword,
        Bucket::Detects,
        Severity::High,
        { "gdrv.sys", "gdrv2.sys", "capcom.sys", "iqvw64e.sys", "dbutil_2_3.sys", "dbutildrv2.sys",
          "rtcore64.sys", "rtcore32.sys", "winring0x64.sys", "winring0.sys", "naldrv.sys",
          "procexp152.sys", "procexp.sys", "kprocesshacker.sys", "kprocesshacker2.sys", "kprocesshacker3.sys",
          "mhyprot2.sys", "mhyprot3.sys", "eneio64.sys", "speedfan.sys", "asio2.sys", "asio3.sys",
          "glckio2.sys", "msio64.sys", "winio64.sys", "phy2mem.sys", "rwdrv.sys", "dbk64.sys",
          "cpuz141.sys", "cpuz145.sys", "cpuz150.sys", "bedaisy_bypass", "zemana" },
        false
    });

    // Basic YARA-like binary markers
    rules_.push_back({
        "BUILTIN_YARA_INJECTION_STRINGS",
        "Suspicious Memory Injection API Combination",
        "Executable contains multiple classic remote-injection API string markers together.",
        RuleType::YaraLike,
        Bucket::Suspicious,
        Severity::Medium,
        { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread" },
        true
    });
}

bool RuleEngine::loadFromJsonFile(const std::wstring& path, std::string* outError) {
    std::ifstream in(path);
    if (!in) {
        if (outError) *outError = "Failed to open JSON rules file";
        return false;
    }

    try {
        nlohmann::json doc;
        in >> doc;
        if (!doc.contains("rules") || !doc["rules"].is_array()) {
            if (outError) *outError = "JSON rules file missing 'rules' array";
            return false;
        }
        for (const auto& item : doc["rules"]) {
            if (!item.is_object()) continue;
            CustomRule r;
            r.id = item.value("id", "CUSTOM_RULE");
            r.name = item.value("name", r.id);
            r.description = item.value("description", "");
            r.severity = ParseSeverity(item.value("severity", "medium"));
            r.bucket = ParseBucket(item.value("bucket", "suspicious"));
            r.matchAll = item.value("match_all", false);
            const std::string typeStr = str::ToLowerAscii(item.value("type", "keyword"));
            if (typeStr == "sha256") r.type = RuleType::Sha256;
            else if (typeStr == "yara" || typeStr == "yaralike") r.type = RuleType::YaraLike;
            else r.type = RuleType::Keyword;

            if (item.contains("patterns") && item["patterns"].is_array()) {
                for (const auto& p : item["patterns"]) {
                    if (p.is_string()) {
                        std::string val = str::Trim(p.get<std::string>());
                        if (!val.empty()) r.patterns.push_back(std::move(val));
                    }
                }
            }
            if (!r.patterns.empty()) {
                rules_.push_back(std::move(r));
            }
        }
        return true;
    } catch (const std::exception& ex) {
        if (outError) *outError = ex.what();
        return false;
    }
}

bool RuleEngine::loadFromYaraLikeFile(const std::wstring& path, std::string* outError) {
    std::ifstream in(path);
    if (!in) {
        if (outError) *outError = "Failed to open YARA-like rules file";
        return false;
    }

    std::string line;
    bool inRule = false;
    bool inStrings = false;
    CustomRule current{};

    while (std::getline(in, line)) {
        const std::string trimmed = str::Trim(line);
        if (trimmed.empty() || trimmed.rfind("//", 0) == 0 || trimmed.rfind("#", 0) == 0) continue;

        if (!inRule && trimmed.rfind("rule ", 0) == 0) {
            std::istringstream iss(trimmed.substr(5));
            std::string ruleName;
            iss >> ruleName;
            if (!ruleName.empty() && ruleName.back() == '{') ruleName.pop_back();
            current = CustomRule{};
            current.id = "YARA_" + ruleName;
            current.name = ruleName;
            current.description = "Matched custom YARA-like rule " + ruleName;
            current.type = RuleType::YaraLike;
            current.bucket = Bucket::Detects;
            current.severity = Severity::High;
            inRule = true;
            inStrings = false;
            continue;
        }

        if (inRule) {
            if (trimmed == "strings:") {
                inStrings = true;
                continue;
            }
            if (trimmed == "condition:") {
                inStrings = false;
                continue;
            }
            if (trimmed == "}") {
                if (!current.patterns.empty()) {
                    rules_.push_back(std::move(current));
                }
                inRule = false;
                inStrings = false;
                continue;
            }
            if (inStrings && trimmed.front() == '$') {
                const auto q1 = trimmed.find('"');
                const auto q2 = trimmed.rfind('"');
                if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1 + 1) {
                    current.patterns.push_back(trimmed.substr(q1 + 1, q2 - q1 - 1));
                }
            } else if (!inStrings) {
                const std::string lower = str::ToLowerAscii(trimmed);
                if (lower.find("all of them") != std::string::npos) {
                    current.matchAll = true;
                }
            }
        }
    }

    return true;
}

void RuleEngine::addRule(CustomRule rule) {
    rules_.push_back(std::move(rule));
}

std::vector<RuleMatch> RuleEngine::matchText(const std::string& text) const {
    std::vector<RuleMatch> matches;
    if (text.empty()) return matches;
    const std::string lowerText = str::ToLowerAscii(text);

    for (const auto& rule : rules_) {
        if (rule.type != RuleType::Keyword || rule.patterns.empty()) continue;
        std::vector<std::string> hits;
        for (const auto& pat : rule.patterns) {
            if (lowerText.find(str::ToLowerAscii(pat)) != std::string::npos) {
                hits.push_back(pat);
                if (!rule.matchAll) break;
            }
        }
        const bool triggered = rule.matchAll ? (hits.size() == rule.patterns.size()) : !hits.empty();
        if (triggered) {
            std::string detail;
            for (std::size_t i = 0; i < hits.size(); ++i) {
                if (i > 0) detail += ", ";
                detail += hits[i];
            }
            matches.push_back({ &rule, detail });
        }
    }
    return matches;
}

std::vector<RuleMatch> RuleEngine::matchHash(const std::string& sha256) const {
    std::vector<RuleMatch> matches;
    if (sha256.empty()) return matches;
    const std::string lowerHash = str::ToLowerAscii(sha256);

    for (const auto& rule : rules_) {
        if (rule.type != RuleType::Sha256) continue;
        for (const auto& pat : rule.patterns) {
            if (str::ToLowerAscii(pat) == lowerHash) {
                matches.push_back({ &rule, lowerHash });
                break;
            }
        }
    }
    return matches;
}

std::vector<RuleMatch> RuleEngine::matchBuffer(const std::uint8_t* data, std::size_t size) const {
    std::vector<RuleMatch> matches;
    if (!data || size == 0) return matches;

    for (const auto& rule : rules_) {
        if (rule.type != RuleType::YaraLike || rule.patterns.empty()) continue;
        std::vector<std::string> hits;
        for (const auto& pat : rule.patterns) {
            if (BufferContainsAsciiCaseInsensitive(data, size, pat) ||
                BufferContainsWideCaseInsensitive(data, size, pat)) {
                hits.push_back(pat);
                if (!rule.matchAll) break;
            }
        }
        const bool triggered = rule.matchAll ? (hits.size() == rule.patterns.size()) : !hits.empty();
        if (triggered) {
            std::string detail;
            for (std::size_t i = 0; i < hits.size(); ++i) {
                if (i > 0) detail += ", ";
                detail += hits[i];
            }
            matches.push_back({ &rule, detail });
        }
    }
    return matches;
}

} // namespace regix::rules
