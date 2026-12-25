#include "core/crypto/hash.hpp"
#include "core/common/raii.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdio>
#include <vector>

namespace regix::crypto {

namespace {

std::string BytesToHex(const std::uint8_t* data, std::size_t size) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

} // namespace

std::string ComputeBufferSha256(const std::uint8_t* data, std::size_t size) {
    if (size > 0 && !data) return {};

    ScopedBCryptAlg alg;
    if (BCryptOpenAlgorithmProvider(alg.put(), BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return {};
    }

    DWORD objLen = 0;
    DWORD cbData = 0;
    if (BCryptGetProperty(alg.get(), BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0) != 0) {
        return {};
    }

    DWORD hashLen = 0;
    if (BCryptGetProperty(alg.get(), BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0) != 0 || hashLen != 32) {
        return {};
    }

    std::vector<UCHAR> hashObj(objLen);
    ScopedBCryptHash hash;
    if (BCryptCreateHash(alg.get(), hash.put(), hashObj.data(), objLen, nullptr, 0, 0) != 0) {
        return {};
    }

    if (size > 0) {
        // Chunk safely in case size > DWORD max
        std::size_t offset = 0;
        constexpr std::size_t kChunk = 16 * 1024 * 1024;
        while (offset < size) {
            const std::size_t toHash = (size - offset) > kChunk ? kChunk : (size - offset);
            if (BCryptHashData(hash.get(), const_cast<PUCHAR>(data + offset), static_cast<ULONG>(toHash), 0) != 0) {
                return {};
            }
            offset += toHash;
        }
    }

    std::array<std::uint8_t, 32> digest{};
    if (BCryptFinishHash(hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        return {};
    }

    return BytesToHex(digest.data(), digest.size());
}

std::string ComputeFileSha256(const std::wstring& filePath, std::atomic<bool>* cancelToken, std::string* outError) {
    if (filePath.empty()) {
        if (outError) *outError = "Empty file path";
        return {};
    }

    ScopedHandle hFile(CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (!hFile) {
        if (outError) *outError = "CreateFileW failed (" + std::to_string(GetLastError()) + ")";
        return {};
    }

    ScopedBCryptAlg alg;
    if (BCryptOpenAlgorithmProvider(alg.put(), BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        if (outError) *outError = "BCryptOpenAlgorithmProvider failed";
        return {};
    }

    DWORD objLen = 0;
    DWORD cbData = 0;
    if (BCryptGetProperty(alg.get(), BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0) != 0) {
        if (outError) *outError = "BCryptGetProperty failed";
        return {};
    }

    std::vector<UCHAR> hashObj(objLen);
    ScopedBCryptHash hash;
    if (BCryptCreateHash(alg.get(), hash.put(), hashObj.data(), objLen, nullptr, 0, 0) != 0) {
        if (outError) *outError = "BCryptCreateHash failed";
        return {};
    }

    std::vector<UCHAR> buffer(64 * 1024);
    DWORD bytesRead = 0;
    for (;;) {
        if (cancelToken && cancelToken->load(std::memory_order_relaxed)) {
            if (outError) *outError = "Cancelled";
            return {};
        }
        if (!ReadFile(hFile.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, nullptr)) {
            if (outError) *outError = "ReadFile failed (" + std::to_string(GetLastError()) + ")";
            return {};
        }
        if (bytesRead == 0) break;
        if (BCryptHashData(hash.get(), buffer.data(), bytesRead, 0) != 0) {
            if (outError) *outError = "BCryptHashData failed";
            return {};
        }
    }

    std::array<std::uint8_t, 32> digest{};
    if (BCryptFinishHash(hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        if (outError) *outError = "BCryptFinishHash failed";
        return {};
    }

    return BytesToHex(digest.data(), digest.size());
}

} // namespace regix::crypto
