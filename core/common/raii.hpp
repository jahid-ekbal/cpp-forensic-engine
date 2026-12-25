#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <cstddef>
#include <string>
#include <utility>

namespace regix {

class ScopedHandle {
public:
    ScopedHandle() noexcept = default;
    explicit ScopedHandle(HANDLE h) noexcept : handle_(h) {}
    ~ScopedHandle() { reset(); }

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    ScopedHandle(ScopedHandle&& other) noexcept : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
    ScopedHandle& operator=(ScopedHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

    void reset(HANDLE h = INVALID_HANDLE_VALUE) noexcept {
        if (valid()) {
            CloseHandle(handle_);
        }
        handle_ = h;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ScopedRegKey {
public:
    ScopedRegKey() noexcept = default;
    explicit ScopedRegKey(HKEY k) noexcept : key_(k) {}
    ~ScopedRegKey() { reset(); }

    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;

    ScopedRegKey(ScopedRegKey&& other) noexcept : key_(std::exchange(other.key_, nullptr)) {}
    ScopedRegKey& operator=(ScopedRegKey&& other) noexcept {
        if (this != &other) {
            reset();
            key_ = std::exchange(other.key_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return key_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] HKEY get() const noexcept { return key_; }
    [[nodiscard]] HKEY* put() noexcept {
        reset();
        return &key_;
    }

    void reset(HKEY k = nullptr) noexcept {
        if (key_) {
            RegCloseKey(key_);
        }
        key_ = k;
    }

private:
    HKEY key_ = nullptr;
};

class ScopedWinHttp {
public:
    ScopedWinHttp() noexcept = default;
    explicit ScopedWinHttp(HINTERNET h) noexcept : handle_(h) {}
    ~ScopedWinHttp() { reset(); }

    ScopedWinHttp(const ScopedWinHttp&) = delete;
    ScopedWinHttp& operator=(const ScopedWinHttp&) = delete;

    ScopedWinHttp(ScopedWinHttp&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    ScopedWinHttp& operator=(ScopedWinHttp&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] HINTERNET get() const noexcept { return handle_; }

    void reset(HINTERNET h = nullptr) noexcept {
        if (handle_) {
            WinHttpCloseHandle(handle_);
        }
        handle_ = h;
    }

private:
    HINTERNET handle_ = nullptr;
};

class ScopedBCryptAlg {
public:
    ScopedBCryptAlg() noexcept = default;
    explicit ScopedBCryptAlg(BCRYPT_ALG_HANDLE h) noexcept : handle_(h) {}
    ~ScopedBCryptAlg() { reset(); }

    ScopedBCryptAlg(const ScopedBCryptAlg&) = delete;
    ScopedBCryptAlg& operator=(const ScopedBCryptAlg&) = delete;

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] BCRYPT_ALG_HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] BCRYPT_ALG_HANDLE* put() noexcept {
        reset();
        return &handle_;
    }

    void reset(BCRYPT_ALG_HANDLE h = nullptr) noexcept {
        if (handle_) {
            BCryptCloseAlgorithmProvider(handle_, 0);
        }
        handle_ = h;
    }

private:
    BCRYPT_ALG_HANDLE handle_ = nullptr;
};

class ScopedBCryptHash {
public:
    ScopedBCryptHash() noexcept = default;
    explicit ScopedBCryptHash(BCRYPT_HASH_HANDLE h) noexcept : handle_(h) {}
    ~ScopedBCryptHash() { reset(); }

    ScopedBCryptHash(const ScopedBCryptHash&) = delete;
    ScopedBCryptHash& operator=(const ScopedBCryptHash&) = delete;

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] BCRYPT_HASH_HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] BCRYPT_HASH_HANDLE* put() noexcept {
        reset();
        return &handle_;
    }

    void reset(BCRYPT_HASH_HANDLE h = nullptr) noexcept {
        if (handle_) {
            BCryptDestroyHash(handle_);
        }
        handle_ = h;
    }

private:
    BCRYPT_HASH_HANDLE handle_ = nullptr;
};

class ScopedServiceHandle {
public:
    ScopedServiceHandle() noexcept = default;
    explicit ScopedServiceHandle(SC_HANDLE h) noexcept : handle_(h) {}
    ~ScopedServiceHandle() { reset(); }

    ScopedServiceHandle(const ScopedServiceHandle&) = delete;
    ScopedServiceHandle& operator=(const ScopedServiceHandle&) = delete;

    ScopedServiceHandle(ScopedServiceHandle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    ScopedServiceHandle& operator=(ScopedServiceHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] SC_HANDLE get() const noexcept { return handle_; }

    void reset(SC_HANDLE h = nullptr) noexcept {
        if (handle_) {
            CloseServiceHandle(handle_);
        }
        handle_ = h;
    }

private:
    SC_HANDLE handle_ = nullptr;
};

// Session/RAM-only secret container that securely wipes memory on clear/destruction.
class SecureString {
public:
    SecureString() = default;
    explicit SecureString(std::string value) : value_(std::move(value)) {}
    ~SecureString() { clear(); }

    SecureString(const SecureString& other) : value_(other.value_) {}
    SecureString& operator=(const SecureString& other) {
        if (this != &other) {
            clear();
            value_ = other.value_;
        }
        return *this;
    }

    SecureString(SecureString&& other) noexcept : value_(std::move(other.value_)) {
        other.clear();
    }
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            clear();
            value_ = std::move(other.value_);
            other.clear();
        }
        return *this;
    }

    void assign(const char* s, std::size_t len) {
        clear();
        value_.assign(s, len);
    }

    void assign(std::string s) {
        clear();
        value_ = std::move(s);
    }

    void clear() noexcept {
        if (!value_.empty()) {
            SecureZeroMemory(value_.data(), value_.size());
            value_.clear();
            value_.shrink_to_fit();
        }
    }

    [[nodiscard]] bool empty() const noexcept { return value_.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return value_.size(); }
    [[nodiscard]] const std::string& view() const noexcept { return value_; }

private:
    std::string value_;
};

} // namespace regix
