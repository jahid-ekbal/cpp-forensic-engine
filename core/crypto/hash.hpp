#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace regix::crypto {

std::string ComputeBufferSha256(const std::uint8_t* data, std::size_t size);
std::string ComputeFileSha256(const std::wstring& filePath, std::atomic<bool>* cancelToken = nullptr, std::string* outError = nullptr);

} // namespace regix::crypto
