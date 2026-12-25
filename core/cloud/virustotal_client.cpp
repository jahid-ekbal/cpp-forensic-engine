#include "core/cloud/virustotal_client.hpp"
#include "core/common/string_util.hpp"

#include <windows.h>
#include <winhttp.h>
#include <nlohmann/json.hpp>

#include <thread>

namespace regix::cloud {

VtLookupResult ParseVirusTotalResponse(int httpStatus, const std::string& jsonBody, const std::string& sha256) {
    VtLookupResult r{};
    r.httpStatus = httpStatus;
    r.sha256 = str::ToLowerAscii(sha256);

    if (httpStatus == 404) {
        r.status = CloudStatus::Unknown404;
        r.message = "Hash not found on VirusTotal";
        return r;
    }
    if (httpStatus == 401 || httpStatus == 403) {
        r.status = CloudStatus::InvalidKey401;
        r.message = "Invalid or unauthorized VirusTotal API key (HTTP " + std::to_string(httpStatus) + ")";
        return r;
    }
    if (httpStatus == 429) {
        r.status = CloudStatus::RateLimited429;
        r.message = "VirusTotal rate limit reached (HTTP 429)";
        return r;
    }
    if (httpStatus < 200 || httpStatus >= 300) {
        r.status = CloudStatus::OfflineError;
        r.message = "VirusTotal returned HTTP " + std::to_string(httpStatus);
        return r;
    }

    try {
        const auto doc = nlohmann::json::parse(jsonBody);
        if (!doc.contains("data") || !doc["data"].is_object()) {
            r.status = CloudStatus::OfflineError;
            r.message = "Unexpected JSON structure (missing data)";
            return r;
        }
        const auto& attrs = doc["data"].value("attributes", nlohmann::json::object());
        const auto& stats = attrs.value("last_analysis_stats", nlohmann::json::object());
        r.malicious = stats.value("malicious", 0);
        r.suspicious = stats.value("suspicious", 0);
        r.harmless = stats.value("harmless", 0);
        r.undetected = stats.value("undetected", 0);
        r.total = r.malicious + r.suspicious + r.harmless + r.undetected;

        if (r.malicious > 0) {
            r.status = CloudStatus::Malicious;
            r.message = std::to_string(r.malicious) + "/" + std::to_string(r.total) + " engines flagged malicious";
        } else {
            r.status = CloudStatus::Clean;
            r.message = "0/" + std::to_string(r.total) + " engines flagged malicious";
        }
    } catch (const std::exception& ex) {
        r.status = CloudStatus::OfflineError;
        r.message = std::string("JSON parse error: ") + ex.what();
    }

    return r;
}

void VirusTotalClient::setSessionApiKey(const SecureString& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    apiKey_ = key;
}

void VirusTotalClient::clearSessionApiKey() {
    std::lock_guard<std::mutex> lock(mutex_);
    apiKey_.clear();
}

bool VirusTotalClient::hasApiKey() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return !apiKey_.empty();
}

void VirusTotalClient::clearCache() {
    std::lock_guard<std::mutex> lock(mutex_);
    cache_.clear();
}

std::size_t VirusTotalClient::cacheSize() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.size();
}

VtLookupResult VirusTotalClient::lookupSha256(
    const std::string& sha256, std::atomic<bool>* cancelToken, bool enforceRateLimit) {
    const std::string lowerHash = str::ToLowerAscii(str::Trim(sha256));
    if (lowerHash.empty()) {
        return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash, "Empty SHA-256 hash" };
    }

    std::string keyCopy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (apiKey_.empty()) {
            return { CloudStatus::SkippedNoKey, 0, 0, 0, 0, 0, 0, lowerHash, "No VirusTotal API key set for this session" };
        }
        auto it = cache_.find(lowerHash);
        if (it != cache_.end()) {
            return it->second;
        }
        keyCopy = apiKey_.view();
    }

    // Free-tier rate limiter: max 4 requests per 60s window
    if (enforceRateLimit) {
        for (;;) {
            if (cancelToken && cancelToken->load(std::memory_order_relaxed)) {
                SecureZeroMemory(keyCopy.data(), keyCopy.size());
                return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash, "Cancelled" };
            }
            bool allowed = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const auto now = std::chrono::steady_clock::now();
                while (!requestTimestamps_.empty() &&
                       std::chrono::duration_cast<std::chrono::seconds>(now - requestTimestamps_.front()).count() >= 60) {
                    requestTimestamps_.erase(requestTimestamps_.begin());
                }
                if (requestTimestamps_.size() < 4) {
                    requestTimestamps_.push_back(now);
                    allowed = true;
                }
            }
            if (allowed) break;
            // Don't sleep indefinitely — return RATE_LIMITED quickly so scans never stall
            SecureZeroMemory(keyCopy.data(), keyCopy.size());
            return { CloudStatus::RateLimited429, 0, 0, 0, 0, 0, 429, lowerHash, "Local rate limit guard (4 req/min)" };
        }
    }

    ScopedWinHttp session(WinHttpOpen(
        L"REGIX-Forensic-Core/7.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0));
    if (!session) {
        SecureZeroMemory(keyCopy.data(), keyCopy.size());
        return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash, "WinHttpOpen failed" };
    }

    WinHttpSetTimeouts(session.get(), 5000, 5000, 8000, 8000);

    ScopedWinHttp connect(WinHttpConnect(session.get(), L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0));
    if (!connect) {
        SecureZeroMemory(keyCopy.data(), keyCopy.size());
        return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash, "WinHttpConnect failed" };
    }

    const std::wstring path = L"/api/v3/files/" + str::Utf8ToWide(lowerHash);
    ScopedWinHttp request(WinHttpOpenRequest(
        connect.get(), L"GET", path.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request) {
        SecureZeroMemory(keyCopy.data(), keyCopy.size());
        return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash, "WinHttpOpenRequest failed" };
    }

    std::wstring headers = L"x-apikey: " + str::Utf8ToWide(keyCopy) + L"\r\naccept: application/json\r\n";
    const BOOL sent = WinHttpSendRequest(
        request.get(), headers.c_str(), static_cast<DWORD>(headers.size()),
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
    SecureZeroMemory(keyCopy.data(), keyCopy.size());

    if (!sent || !WinHttpReceiveResponse(request.get(), nullptr)) {
        return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, 0, lowerHash,
                 "Network request failed (" + std::to_string(GetLastError()) + ")" };
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(
        request.get(),
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX,
        &statusCode,
        &statusSize,
        WINHTTP_NO_HEADER_INDEX);

    std::string body;
    for (;;) {
        if (cancelToken && cancelToken->load(std::memory_order_relaxed)) {
            return { CloudStatus::OfflineError, 0, 0, 0, 0, 0, static_cast<int>(statusCode), lowerHash, "Cancelled" };
        }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &avail) || avail == 0) break;
        if (body.size() > 4 * 1024 * 1024) break; // safety cap
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk.data(), avail, &read) || read == 0) break;
        chunk.resize(read);
        body += chunk;
    }

    VtLookupResult result = ParseVirusTotalResponse(static_cast<int>(statusCode), body, lowerHash);

    // Cache definitive outcomes (never cache transient offline/429 errors)
    if (result.status == CloudStatus::Malicious ||
        result.status == CloudStatus::Clean ||
        result.status == CloudStatus::Unknown404) {
        std::lock_guard<std::mutex> lock(mutex_);
        cache_[lowerHash] = result;
    }

    return result;
}

} // namespace regix::cloud
