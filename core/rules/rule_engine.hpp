#pragma once

#include "core/common/types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace regix::rules {

enum class RuleType {
    Keyword,
    Sha256,
    YaraLike
};

struct CustomRule {
    std::string id;
    std::string name;
    std::string description;
    RuleType type = RuleType::Keyword;
    Bucket bucket = Bucket::Suspicious;
    Severity severity = Severity::Medium;
    std::vector<std::string> patterns; // Keywords, SHA-256 hashes, or YARA-style strings
    bool matchAll = false;             // true = all patterns required; false = any pattern
};

struct RuleMatch {
    const CustomRule* rule = nullptr;
    std::string matchedDetail;
};

class RuleEngine {
public:
    RuleEngine();

    void loadDefaults();
    bool loadFromJsonFile(const std::wstring& path, std::string* outError = nullptr);
    bool loadFromYaraLikeFile(const std::wstring& path, std::string* outError = nullptr);
    void addRule(CustomRule rule);

    [[nodiscard]] const std::vector<CustomRule>& rules() const noexcept { return rules_; }

    // Matches filename/path/text keywords (case-insensitive)
    [[nodiscard]] std::vector<RuleMatch> matchText(const std::string& text) const;
    // Matches exact SHA-256 hash (case-insensitive)
    [[nodiscard]] std::vector<RuleMatch> matchHash(const std::string& sha256) const;
    // Matches raw binary buffer against YARA-style ASCII & UTF-16LE patterns
    [[nodiscard]] std::vector<RuleMatch> matchBuffer(const std::uint8_t* data, std::size_t size) const;

private:
    std::vector<CustomRule> rules_;
};

} // namespace regix::rules
