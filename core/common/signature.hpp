#pragma once

#include <string>
#include <string_view>

namespace regix::sig {

enum class SignatureState {
    Valid,
    Unsigned,
    InvalidOrTampered,
    UntrustedRoot,
    Expired,
    FileNotFound,
    Error
};

struct SignatureInfo {
    SignatureState state = SignatureState::Error;
    std::string signer;
    bool isMicrosoft = false;
    long statusCode = 0;
};

SignatureInfo VerifyFileSignature(const std::wstring& filePath);
const char* ToString(SignatureState state) noexcept;

// Returns true if the path resides inside a genuine Windows directory (System32, SysWOW64, Windows, WinSxS).
bool IsInWindowsSystemPath(std::wstring_view path);

// Returns true if the path resides in an unusual/high-risk location (Temp, AppData, Downloads, Users\Public).
bool IsInUnusualExecutionPath(std::wstring_view path);

// Returns true if a file matches a legitimate Windows binary name inside the real Windows directory.
bool IsKnownLegitWindowsBinary(std::wstring_view path);

} // namespace regix::sig
