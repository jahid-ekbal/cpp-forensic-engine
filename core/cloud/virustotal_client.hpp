#pragma once

#include "core/common/raii.hpp"
#include "core/common/types.hpp"

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace regix::cloud {

struct VtLookupResult {
    CloudStatus status = CloudStatus::NotChecked;
    int malicious = 0;
    int suspicious = 0;
    int harmless = 0;
    int undetected = 0;
    int total = 0;
    int httpStatus = 0;
    std::string sha256;
    std::string message;
};

// Parse VirusTotal v3 /api/v3/files/{hash} JSON body (unit-testable, no network required).
VtLookupResult ParseVirusTotalResponse(int httpStatus, const std::string& jsonBody, const std::string& sha256);

class VirusTotalClient {
public:
    VirusTotalClient() = default;

    // Session/RAM-only API key setter (never persisted to disk or registry).
    void setSessionApiKey(const SecureString& key);
    void clearSessionApiKey();
    [[nodiscard]] bool hasApiKey() const;

    // Respects free-tier rate limit (4 requests/min) and caches results in RAM for this session.
    VtLookupResult lookupSha256(const std::string& sha256, std::atomic<bool>* cancelToken = nullptr, bool enforceRateLimit = true);

    void clearCache();
    [[nodiscard]] std::size_t cacheSize() const;

private:
    mutable std::mutex mutex_;
    SecureString apiKey_;
    std::unordered_map<std::string, VtLookupResult> cache_;
    std::vector<std::chrono::steady_clock::time_point> requestTimestamps_;
};

} // namespace regix::cloud
