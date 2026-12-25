#include "core/cloud/virustotal_client.hpp"
#include "core/common/string_util.hpp"
#include "core/crypto/hash.hpp"
#include "core/crypto/pe_analyzer.hpp"
#include "core/rules/rule_engine.hpp"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

void Expect(bool cond, const char* name) {
    if (cond) {
        std::cout << "[PASS] " << name << "\n";
    } else {
        std::cerr << "[FAIL] " << name << "\n";
        g_failed++;
    }
}

std::vector<std::uint8_t> BuildMinimalPe64(const char* sectionName, bool isDotNet, bool isDll) {
    std::vector<std::uint8_t> buf(1024, 0);

    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    std::memcpy(buf.data(), &dos, sizeof(dos));

    const DWORD peSig = IMAGE_NT_SIGNATURE;
    std::memcpy(buf.data() + 0x80, &peSig, sizeof(peSig));

    IMAGE_FILE_HEADER fh{};
    fh.Machine = IMAGE_FILE_MACHINE_AMD64;
    fh.NumberOfSections = 1;
    fh.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh.Characteristics = isDll ? IMAGE_FILE_DLL : IMAGE_FILE_EXECUTABLE_IMAGE;
    std::memcpy(buf.data() + 0x84, &fh, sizeof(fh));

    IMAGE_OPTIONAL_HEADER64 opt{};
    opt.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    if (isDotNet) {
        opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress = 0x2000;
        opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size = 0x48;
    }
    std::memcpy(buf.data() + 0x84 + sizeof(IMAGE_FILE_HEADER), &opt, sizeof(opt));

    IMAGE_SECTION_HEADER sec{};
    const std::size_t nameLen = (std::min)(std::strlen(sectionName), std::size_t{ 8 });
    std::memcpy(sec.Name, sectionName, nameLen);
    sec.SizeOfRawData = 0;
    sec.PointerToRawData = 0x200;
    const std::size_t secOff = 0x84 + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64);
    std::memcpy(buf.data() + secOff, &sec, sizeof(sec));
    return buf;
}

} // namespace

int main() {
    // 1. CNG SHA-256 known vectors
    Expect(regix::crypto::ComputeBufferSha256(nullptr, 0) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256 empty buffer");
    const char* abc = "abc";
    Expect(regix::crypto::ComputeBufferSha256(reinterpret_cast<const std::uint8_t*>(abc), 3) ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        // //    "SHA-256 'abc'");

    // 2. PE header, bounds & packer & extension mismatch
    {
        const auto peUpx = BuildMinimalPe64("UPX0", false, false);
        const auto res = regix::pe::AnalyzePeBuffer(peUpx.data(), peUpx.size(), L"cheat.exe");
        Expect(res.isValidPe && res.is64Bit && !res.isDll, "Valid PE64 parsed");
        Expect(res.isPacked && res.detectedPacker == "UPX", "UPX packer detected");
        Expect(!res.extensionMismatch, "Normal .exe has no extension mismatch");

        const auto disguised = regix::pe::AnalyzePeBuffer(peUpx.data(), peUpx.size(), L"photo.png");
        Expect(disguised.extensionMismatch && disguised.actualFileKind == "PE_EXE", "Disguised PE as .png flagged");

        const auto peVmp = BuildMinimalPe64(".vmp0", true, true);
        const auto resVmp = regix::pe::AnalyzePeBuffer(peVmp.data(), peVmp.size(), L"mod.dll");
        Expect(resVmp.isDll && resVmp.isDotNet && resVmp.detectedPacker == "VMProtect", "PE64 DLL + .NET + VMProtect detected");

        // Truncated/corrupt PE with out-of-bounds e_lfanew must NOT crash
        std::vector<std::uint8_t> badPe(128, 0);
        IMAGE_DOS_HEADER dos{};
        dos.e_magic = IMAGE_DOS_SIGNATURE;
        dos.e_lfanew = 0x7FFFFFF0;
        std::memcpy(badPe.data(), &dos, sizeof(dos));
        const auto badRes = regix::pe::AnalyzePeBuffer(badPe.data(), badPe.size(), L"bad.exe");
        Expect(!badRes.isValidPe, "Corrupt out-of-bounds PE safely rejected");
    }

    // 3. Disguised ZIP archive check
    {
        const std::vector<std::uint8_t> fakePng = { 'P', 'K', 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        const auto res = regix::pe::AnalyzePeBuffer(fakePng.data(), fakePng.size(), L"notes.txt");
        Expect(res.isArchiveDisguised && res.extensionMismatch && res.actualFileKind == "ZIP", "ZIP disguised as .txt detected");
    }

    // 4. VirusTotal JSON response parser & HTTP status mapping
    {
        const std::string malJson = R"({"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":2,"harmless":0,"undetected":56}}}})";
        const auto rMal = regix::cloud::ParseVirusTotalResponse(200, malJson, "ABC");
        Expect(rMal.status == regix::CloudStatus::Malicious && rMal.malicious == 12 && rMal.total == 70, "VT 200 malicious parsed");

        const std::string cleanJson = R"({"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":5,"undetected":65}}}})";
        const auto rClean = regix::cloud::ParseVirusTotalResponse(200, cleanJson, "ABC");
        Expect(rClean.status == regix::CloudStatus::Clean && rClean.malicious == 0, "VT 200 clean parsed");

        Expect(regix::cloud::ParseVirusTotalResponse(404, "", "ABC").status == regix::CloudStatus::Unknown404, "VT 404 mapped");
        Expect(regix::cloud::ParseVirusTotalResponse(429, "", "ABC").status == regix::CloudStatus::RateLimited429, "VT 429 mapped");
        Expect(regix::cloud::ParseVirusTotalResponse(401, "", "ABC").status == regix::CloudStatus::InvalidKey401, "VT 401 mapped");
        Expect(regix::cloud::ParseVirusTotalResponse(200, "{bad json", "ABC").status == regix::CloudStatus::OfflineError, "VT malformed JSON handled");
    }

    // 5. Custom rule engine (Keyword, SHA-256, YARA-like)
    {
        regix::rules::RuleEngine re;
        Expect(!re.matchText("aimbot_loader.exe").empty(), "RuleEngine catches default cheat keyword");
        Expect(re.matchText("C:\\Windows\\regedit.exe").empty(), "RuleEngine does not false-positive regedit");

        regix::rules::CustomRule hashRule;
        hashRule.id = "TEST_HASH";
        hashRule.name = "Test Hash";
        hashRule.type = regix::rules::RuleType::Sha256;
        hashRule.patterns = { "deadbeef" };
        re.addRule(hashRule);
        Expect(!re.matchHash("DEADBEEF").empty(), "RuleEngine SHA-256 case-insensitive match");

        const std::string blob = "xxxxVirtualAllocEx---WriteProcessMemory---CreateRemoteThreadxxxx";
        Expect(!re.matchBuffer(reinterpret_cast<const std::uint8_t*>(blob.data()), blob.size()).empty(),
               "RuleEngine YARA-like AND pattern match");
    }

    // 6. Privacy masking & escaping
    {
        Expect(regix::str::MaskUsername("C:\\Users\\Alice\\Downloads\\tool.exe", "Alice") ==
                   "C:\\Users\\<USER>\\Downloads\\tool.exe",
               "Username masking in path");
        Expect(regix::str::EscapeHtml("<script>\"&'</script>") ==
                   "&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;",
               "HTML escaping");
        Expect(regix::str::EscapeCsv("a,b\"c") == "\"a,b\"\"c\"", "CSV escaping");
    }

    // 7. SecureString memory wipe
    {
        regix::SecureString sec("super_secret_key_12345");
        Expect(!sec.empty() && sec.size() == 22, "SecureString stores value");
        sec.clear();
        Expect(sec.empty() && sec.size() == 0, "SecureString clears cleanly");
    }

    std::cout << "\nTotal failures: " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
