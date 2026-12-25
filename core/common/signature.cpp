#include "core/common/signature.hpp"
#include "core/common/string_util.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <array>
#include <filesystem>
#include <vector>

namespace fs = std::filesystem;

namespace regix::sig {

namespace {

std::string ExtractSignerName(const std::wstring& filePath) {
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD dwEncoding = 0;
    DWORD dwContentType = 0;
    DWORD dwFormatType = 0;

    const BOOL ok = CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        filePath.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        &dwEncoding,
        &dwContentType,
        &dwFormatType,
        &hStore,
        &hMsg,
        nullptr);
    if (!ok || !hMsg || !hStore) {
        if (hMsg) CryptMsgClose(hMsg);
        if (hStore) CertCloseStore(hStore, 0);
        return {};
    }

    std::string signer;
    DWORD dwSignerInfoSize = 0;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &dwSignerInfoSize) && dwSignerInfoSize > 0) {
        std::vector<BYTE> buffer(dwSignerInfoSize);
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buffer.data(), &dwSignerInfoSize)) {
            const auto* pSignerInfo = reinterpret_cast<const CMSG_SIGNER_INFO*>(buffer.data());
            CERT_INFO certInfo{};
            certInfo.Issuer = pSignerInfo->Issuer;
            certInfo.SerialNumber = pSignerInfo->SerialNumber;
            PCCERT_CONTEXT pCert = CertFindCertificateInStore(
                hStore,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                &certInfo,
                nullptr);
            if (pCert) {
                wchar_t nameBuf[256]{};
                const DWORD cch = CertGetNameStringW(
                    pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, static_cast<DWORD>(std::size(nameBuf)));
                if (cch > 1) {
                    signer = str::WideToUtf8(std::wstring_view(nameBuf, cch - 1));
                }
                CertFreeCertificateContext(pCert);
            }
        }
    }

    CryptMsgClose(hMsg);
    CertCloseStore(hStore, 0);
    return signer;
}

// Verifies Windows catalog-signed OS binaries (e.g. System32 DLLs signed via CatRoot).
bool VerifyCatalogSignature(const std::wstring& filePath, std::string& outSigner, bool& outIsMicrosoft) {
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    HCATADMIN hCatAdmin = nullptr;
    if (!CryptCATAdminAcquireContext(&hCatAdmin, nullptr, 0)) {
        CloseHandle(hFile);
        return false;
    }

    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle(hFile, &hashSize, nullptr, 0);
    if (hashSize == 0) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        CloseHandle(hFile);
        return false;
    }

    std::vector<BYTE> hash(hashSize);
    const BOOL hashed = CryptCATAdminCalcHashFromFileHandle(hFile, &hashSize, hash.data(), 0);
    CloseHandle(hFile);
    if (!hashed) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), hashSize, 0, nullptr);
    if (!hCatInfo) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    CATALOG_INFO catInfo{};
    catInfo.cbStruct = sizeof(catInfo);
    bool valid = false;
    if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
        std::wstring memberTag;
        memberTag.reserve(hashSize * 2);
        static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
        for (BYTE b : hash) {
            memberTag.push_back(kHex[(b >> 4) & 0x0F]);
            memberTag.push_back(kHex[b & 0x0F]);
        }

        WINTRUST_CATALOG_INFO wci{};
        wci.cbStruct = sizeof(wci);
        wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
        wci.pcwszMemberFilePath = filePath.c_str();
        wci.pcwszMemberTag = memberTag.c_str();
        wci.pbCalculatedFileHash = hash.data();
        wci.cbCalculatedFileHash = hashSize;

        WINTRUST_DATA wtd{};
        wtd.cbStruct = sizeof(wtd);
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        wtd.pCatalog = &wci;

        GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        const LONG st = WinVerifyTrust(nullptr, &policyGuid, &wtd);
        if (st == ERROR_SUCCESS) {
            valid = true;
            outSigner = ExtractSignerName(catInfo.wszCatalogFile);
            outIsMicrosoft = str::ContainsCaseInsensitive(outSigner, "microsoft");
        }
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policyGuid, &wtd);
    }

    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
    CryptCATAdminReleaseContext(hCatAdmin, 0);
    return valid;
}

} // namespace

SignatureInfo VerifyFileSignature(const std::wstring& filePath) {
    SignatureInfo info{};
    const std::wstring normalized = str::NormalizeWindowsPath(filePath);
    if (normalized.empty()) {
        info.state = SignatureState::FileNotFound;
        return info;
    }

    std::error_code ec;
    if (!fs::exists(fs::path(normalized), ec) || ec) {
        info.state = SignatureState::FileNotFound;
        return info;
    }

    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileData.pcwszFilePath = normalized.c_str();

    WINTRUST_DATA trustData{};
    trustData.cbStruct = sizeof(WINTRUST_DATA);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE; // Offline-safe, fast
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;
    trustData.pFile = &fileData;

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &policyGuid, &trustData);
    info.statusCode = status;

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &trustData);

    switch (status) {
        case ERROR_SUCCESS:
            info.state = SignatureState::Valid;
            info.signer = ExtractSignerName(normalized);
            info.isMicrosoft = str::ContainsCaseInsensitive(info.signer, "microsoft");
            break;
        case TRUST_E_NOSIGNATURE:
            if (VerifyCatalogSignature(normalized, info.signer, info.isMicrosoft)) {
                info.state = SignatureState::Valid;
                info.statusCode = ERROR_SUCCESS;
            } else {
                info.state = SignatureState::Unsigned;
            }
            break;
        case TRUST_E_EXPLICIT_DISTRUST:
        case TRUST_E_BAD_DIGEST:
        case CRYPT_E_SECURITY_SETTINGS:
            info.state = SignatureState::InvalidOrTampered;
            break;
        case CERT_E_UNTRUSTEDROOT:
            info.state = SignatureState::UntrustedRoot;
            info.signer = ExtractSignerName(normalized);
            break;
        case CERT_E_EXPIRED:
            info.state = SignatureState::Expired;
            info.signer = ExtractSignerName(normalized);
            break;
        case TRUST_E_SUBJECT_FORM_UNKNOWN:
            info.state = SignatureState::Unsigned;
            break;
        default:
            info.state = SignatureState::Error;
            break;
    }

    return info;
}

const char* ToString(SignatureState state) noexcept {
    switch (state) {
        case SignatureState::Valid: return "VALID";
        case SignatureState::Unsigned: return "UNSIGNED";
        case SignatureState::InvalidOrTampered: return "INVALID_OR_TAMPERED";
        case SignatureState::UntrustedRoot: return "UNTRUSTED_ROOT";
        case SignatureState::Expired: return "EXPIRED";
        case SignatureState::FileNotFound: return "FILE_NOT_FOUND";
        case SignatureState::Error: return "ERROR";
    }
    return "UNKNOWN";
}

bool IsInWindowsSystemPath(std::wstring_view path) {
    const std::wstring lower = str::ToLowerWide(str::NormalizeWindowsPath(path));
    wchar_t winDirBuf[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDirBuf, MAX_PATH) == 0) return false;
    const std::wstring winDir = str::ToLowerWide(winDirBuf);
    if (lower.rfind(winDir + L"\\system32\\", 0) == 0 ||
        lower.rfind(winDir + L"\\syswow64\\", 0) == 0 ||
        lower.rfind(winDir + L"\\winsxs\\", 0) == 0 ||
        lower.rfind(winDir + L"\\regedit.exe", 0) == 0 ||
        lower.rfind(winDir + L"\\explorer.exe", 0) == 0 ||
        lower.rfind(winDir + L"\\notepad.exe", 0) == 0) {
        return true;
    }
    return false;
}

bool IsInUnusualExecutionPath(std::wstring_view path) {
    const std::wstring lower = str::ToLowerWide(str::NormalizeWindowsPath(path));
    static constexpr std::array<std::wstring_view, 7> kRisky = {
        L"\\temp\\",
        L"\\appdata\\local\\temp\\",
        L"\\downloads\\",
        L"\\users\\public\\",
        L"\\$recycle.bin\\",
        L"\\programdata\\temp\\",
        L"\\perflogs\\"
    };
    for (auto token : kRisky) {
        if (lower.find(token) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

bool IsKnownLegitWindowsBinary(std::wstring_view path) {
    if (!IsInWindowsSystemPath(path)) return false;
    const fs::path p(str::NormalizeWindowsPath(path));
    const std::wstring fname = str::ToLowerWide(p.filename().wstring());
    static constexpr std::array<std::wstring_view, 18> kLegit = {
        L"regedit.exe", L"cmd.exe", L"powershell.exe", L"pwsh.exe", L"explorer.exe",
        L"svchost.exe", L"csrss.exe", L"dwm.exe", L"lsass.exe", L"services.exe",
        L"winlogon.exe", L"wininit.exe", L"smss.exe", L"taskmgr.exe", L"conhost.exe",
        L"rundll32.exe", L"regsvr32.exe", L"notepad.exe"
    };
    for (auto name : kLegit) {
        if (fname == name) {
            return VerifyFileSignature(str::NormalizeWindowsPath(path)).state == SignatureState::Valid;
        }
    }
    return false;
}

} // namespace regix::sig
