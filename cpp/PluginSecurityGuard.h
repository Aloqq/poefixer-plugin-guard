#pragma once
// POEFixer Plugin Security Guard (header-only, C++20, Windows).
// Link against: bcrypt.lib
//
// Evaluates a plugin DLL BEFORE LoadLibraryW():
//   1. Computes SHA-256 of the DLL on disk.
//   2. Parses PE32+ imports, section entropy, and ASCII/UTF-16LE strings offline
//      (catches network APIs, HTTP POST/PUT, webhooks, shell/process APIs,
//      credential access, memory injection, and packed/obfuscated binaries).
//   3. Optionally merges server-side VirusTotal & capability-diff verdicts from
//      plugins_security.json.
//   4. Enforces "block by default" with a per-SHA-256 user consent store
//      ("Run at my own risk"): any DLL update automatically invalidates old consent.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace poefixer::security {

enum class RiskLevel {
    Safe = 0,
    Caution = 1,
    HighRisk = 2,
    Blocked = 3,
};

enum class LoadDecision {
    Allow = 0,
    WarnAndAllow = 1,
    BlockRequireConsent = 2,
};

struct ManifestVerdict {
    bool found = false;
    std::string sha256;
    RiskLevel riskLevel = RiskLevel::Safe;
    bool blockByDefault = false;
    int vtMalicious = 0;
    int vtSuspicious = 0;
    int vtTotalEngines = 0;
    std::string vtReportUrl;
    std::vector<std::string> capabilities;
    std::vector<std::string> newCapabilities;
    std::vector<std::string> warnings;
};

struct EvaluationResult {
    std::string sha256;
    RiskLevel riskLevel = RiskLevel::Safe;
    LoadDecision decision = LoadDecision::Allow;
    bool consentAlreadyGranted = false;
    std::set<std::string> capabilities;
    std::set<std::string> domains;
    std::vector<std::string> urls;
    std::vector<std::string> warnings;
    std::string vtReportUrl;
};

// Stores user's "Run at my own risk" approvals keyed by (pluginId -> approved SHA-256).
// Because consent is bound to the exact SHA-256, updating a plugin automatically
// resets consent if the new binary is flagged.
class ConsentStore {
public:
    bool Load(const std::filesystem::path& filePath) {
        m_approved.clear();
        std::ifstream in(filePath);
        if (!in.is_open()) return false;
        std::string line;
        while (std::getline(in, line)) {
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string id = line.substr(0, eq);
            std::string hash = line.substr(eq + 1);
            while (!hash.empty() && (hash.back() == '\r' || hash.back() == '\n')) hash.pop_back();
            if (!id.empty() && hash.size() == 64) {
                m_approved[id] = hash;
            }
        }
        return true;
    }

    bool Save(const std::filesystem::path& filePath) const {
        if (filePath.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(filePath.parent_path(), ec);
        }
        std::ofstream out(filePath, std::ios::trunc);
        if (!out.is_open()) return false;
        for (const auto& [id, hash] : m_approved) {
            out << id << '=' << hash << '\n';
        }
        return true;
    }

    bool IsApproved(const std::string& pluginId, const std::string& sha256) const {
        auto it = m_approved.find(pluginId);
        return it != m_approved.end() && it->second == sha256;
    }

    void Approve(const std::string& pluginId, const std::string& sha256) {
        m_approved[pluginId] = sha256;
    }

    void Revoke(const std::string& pluginId) {
        m_approved.erase(pluginId);
    }

private:
    std::map<std::string, std::string> m_approved;
};

namespace detail {

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline double ShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double ent = 0.0;
    const double dlen = static_cast<double>(len);
    for (size_t c : counts) {
        if (c > 0) {
            const double p = static_cast<double>(c) / dlen;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

struct PeSection {
    std::string name;
    uint32_t vSize = 0;
    uint32_t vAddr = 0;
    uint32_t rawSize = 0;
    uint32_t rawOff = 0;
    bool executable = false;
    double entropy = 0.0;
};

inline bool RvaToOffset(uint32_t rva, const std::vector<PeSection>& secs, size_t& outOff) {
    for (const auto& s : secs) {
        const uint32_t span = std::max(s.vSize, s.rawSize);
        if (rva >= s.vAddr && rva < s.vAddr + span) {
            outOff = static_cast<size_t>(s.rawOff) + (rva - s.vAddr);
            return true;
        }
    }
    return false;
}

inline std::string ReadCStr(const std::vector<uint8_t>& buf, size_t off, size_t maxLen = 256) {
    if (off >= buf.size()) return {};
    size_t end = off;
    const size_t limit = std::min(buf.size(), off + maxLen);
    while (end < limit && buf[end] != 0) ++end;
    return std::string(reinterpret_cast<const char*>(buf.data() + off), end - off);
}

inline bool ContainsExactTokenAsciiOrUtf16(const std::vector<uint8_t>& buf, const char* token) {
    const size_t len = std::strlen(token);
    if (len == 0 || buf.size() < len + 2) return false;

    // Exact NUL-delimited ASCII match (e.g. "\0POST\0")
    for (size_t i = 1; i + len < buf.size(); ++i) {
        if (buf[i - 1] == 0 && buf[i + len] == 0 && std::memcmp(buf.data() + i, token, len) == 0) {
            return true;
        }
    }
    // Exact NUL-delimited UTF-16LE match (e.g. L"POST" used in WinHttpOpenRequest)
    const size_t wlen = len * 2;
    if (buf.size() >= wlen + 4) {
        for (size_t i = 2; i + wlen + 2 <= buf.size(); i += 2) {
            if (buf[i - 2] != 0 || buf[i - 1] != 0) continue;
            if (buf[i + wlen] != 0 || buf[i + wlen + 1] != 0) continue;
            bool match = true;
            for (size_t k = 0; k < len; ++k) {
                if (buf[i + k * 2] != static_cast<uint8_t>(token[k]) || buf[i + k * 2 + 1] != 0) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

inline bool ContainsSubstringCaseInsensitiveAscii(const std::vector<uint8_t>& buf, const std::string& needleLower) {
    if (needleLower.empty() || buf.size() < needleLower.size()) return false;
    for (size_t i = 0; i + needleLower.size() <= buf.size(); ++i) {
        bool ok = true;
        for (size_t k = 0; k < needleLower.size(); ++k) {
            uint8_t ch = buf[i + k];
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<uint8_t>(ch - 'A' + 'a');
            if (ch != static_cast<uint8_t>(needleLower[k])) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

inline bool IsHostChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '.';
}

inline bool IsUrlChar(char c) {
    return (c >= '!' && c <= '~') && c != '"' && c != '\'' && c != '<' && c != '>' && c != '\\' && c != '`';
}

inline std::string ExtractHostFromUrl(const std::string& url) {
    const auto scheme = url.find("://");
    if (scheme == std::string::npos) return {};
    size_t start = scheme + 3;
    size_t end = start;
    while (end < url.size() && IsHostChar(url[end])) ++end;
    std::string host = ToLowerAscii(url.substr(start, end - start));
    if (host.find('.') == std::string::npos || host.size() < 4) return {};
    return host;
}

inline bool LooksLikeStandaloneDomain(const std::string& s) {
    if (s.size() < 4 || s.size() > 80) return false;
    if (s.front() == '.' || s.back() == '.' || s.front() == '-' || s.back() == '-') return false;
    size_t dots = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (!IsHostChar(c)) return false;
        if (c == '.') {
            ++dots;
            if (i > 0 && s[i - 1] == '.') return false;
        }
    }
    if (dots == 0 || dots > 3) return false;
    const auto lastDot = s.rfind('.');
    const std::string tld = ToLowerAscii(s.substr(lastDot + 1));
    static const char* kTlds[] = {
        "com", "net", "org", "io", "gg", "ninja", "in", "ru", "de", "uk",
        "eu", "app", "dev", "me", "tv", "xyz", "site", "info", "co", "ai", "pro"
    };
    for (const char* k : kTlds) {
        if (tld == k) return true;
    }
    return false;
}

inline void ExtractUrlsAndDomains(
    const std::vector<uint8_t>& buf,
    std::set<std::string>& outDomains,
    std::vector<std::string>& outUrls)
{
    std::set<std::string> uniqueUrls;

    auto processString = [&](const std::string& s) {
        if (s.size() < 4) return;
        size_t pos = 0;
        while ((pos = s.find("http", pos)) != std::string::npos) {
            if (s.compare(pos, 8, "https://") == 0 || s.compare(pos, 7, "http://") == 0) {
                size_t end = pos;
                while (end < s.size() && IsUrlChar(s[end]) && (end - pos) < 180) ++end;
                std::string u = s.substr(pos, end - pos);
                std::string host = ExtractHostFromUrl(u);
                if (!host.empty() && host != "www.virustotal.com" && host != "schemas.microsoft.com" && host != "www.w3.org") {
                    outDomains.insert(host);
                    if (uniqueUrls.size() < 20) uniqueUrls.insert(u);
                }
                pos = end;
            } else {
                pos += 4;
            }
        }
        // Catch standalone hostnames passed to WinHttpConnect (e.g. L"poe.ninja", "api.github.com")
        if (LooksLikeStandaloneDomain(s)) {
            const std::string low = ToLowerAscii(s);
            if (low != "www.virustotal.com" && low.find("microsoft.") == std::string::npos &&
                low.find("ocornut.") == std::string::npos && low.find("imgui.") == std::string::npos) {
                outDomains.insert(low);
            }
        }
    };

    // Scan ASCII strings
    for (size_t i = 0; i < buf.size(); ) {
        if (buf[i] >= 0x20 && buf[i] <= 0x7E) {
            size_t start = i;
            while (i < buf.size() && buf[i] >= 0x20 && buf[i] <= 0x7E && (i - start) < 220) ++i;
            if (i - start >= 4) {
                processString(std::string(reinterpret_cast<const char*>(buf.data() + start), i - start));
            }
        } else {
            ++i;
        }
    }

    // Scan UTF-16LE strings (WinHTTP wide hostnames like L"poe.ninja")
    for (size_t i = 0; i + 1 < buf.size(); ) {
        if (buf[i] >= 0x20 && buf[i] <= 0x7E && buf[i + 1] == 0) {
            std::string s;
            while (i + 1 < buf.size() && buf[i] >= 0x20 && buf[i] <= 0x7E && buf[i + 1] == 0 && s.size() < 220) {
                s.push_back(static_cast<char>(buf[i]));
                i += 2;
            }
            if (s.size() >= 4) processString(s);
        } else {
            ++i;
        }
    }

    outUrls.assign(uniqueUrls.begin(), uniqueUrls.end());
}

} // namespace detail

inline std::string ComputeBytesSha256(const std::vector<uint8_t>& bytes) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string hex;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return hex;

    DWORD objLen = 0, cbData = 0, hashLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0);

    std::vector<uint8_t> hashObj(objLen);
    std::vector<uint8_t> hashOut(hashLen);

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0) == 0) {
        if (!bytes.empty()) {
            BCryptHashData(hHash, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()), 0);
        }
        if (BCryptFinishHash(hHash, hashOut.data(), hashLen, 0) == 0) {
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            for (uint8_t b : hashOut) oss << std::setw(2) << static_cast<int>(b);
            hex = oss.str();
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hex;
}

inline EvaluationResult EvaluatePlugin(
    const std::string& pluginId,
    const std::filesystem::path& dllPath,
    const ManifestVerdict& manifest,
    const ConsentStore& consentStore)
{
    EvaluationResult res;

    std::ifstream in(dllPath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        res.riskLevel = RiskLevel::Blocked;
        res.decision = LoadDecision::BlockRequireConsent;
        res.warnings.push_back("Failed to open plugin DLL for security inspection.");
        return res;
    }
    const auto fileSize = static_cast<size_t>(in.tellg());
    in.seekg(0);
    std::vector<uint8_t> buf(fileSize);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(fileSize));
    in.close();

    res.sha256 = ComputeBytesSha256(buf);
    res.vtReportUrl = manifest.vtReportUrl.empty()
        ? ("https://www.virustotal.com/gui/file/" + res.sha256)
        : manifest.vtReportUrl;

    auto bumpRisk = [&](RiskLevel lvl) {
        if (static_cast<int>(lvl) > static_cast<int>(res.riskLevel)) {
            res.riskLevel = lvl;
        }
    };

    // --- 1. Local offline PE32+ static inspection (never loads the DLL) ---
    if (buf.size() >= 0x100 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t peOff = 0;
        std::memcpy(&peOff, buf.data() + 0x3C, sizeof(peOff));
        if (peOff + 24 <= buf.size() && std::memcmp(buf.data() + peOff, "PE\0\0", 4) == 0) {
            uint16_t numSections = 0, optSize = 0;
            std::memcpy(&numSections, buf.data() + peOff + 6, sizeof(numSections));
            std::memcpy(&optSize, buf.data() + peOff + 20, sizeof(optSize));
            const size_t optOff = peOff + 24;
            uint16_t magic = 0;
            std::memcpy(&magic, buf.data() + optOff, sizeof(magic));
            const bool isPe64 = (magic == 0x20B);

            uint32_t importRva = 0;
            const size_t ddOff = optOff + (isPe64 ? 112 : 96);
            if (ddOff + 16 <= buf.size()) {
                std::memcpy(&importRva, buf.data() + ddOff + 8, sizeof(importRva));
            }

            std::vector<detail::PeSection> sections;
            const size_t secOff = optOff + optSize;
            for (uint16_t i = 0; i < numSections; ++i) {
                const size_t o = secOff + i * 40;
                if (o + 40 > buf.size()) break;
                detail::PeSection s;
                s.name = detail::ReadCStr(buf, o, 8);
                std::memcpy(&s.vSize, buf.data() + o + 8, 4);
                std::memcpy(&s.vAddr, buf.data() + o + 12, 4);
                std::memcpy(&s.rawSize, buf.data() + o + 16, 4);
                std::memcpy(&s.rawOff, buf.data() + o + 20, 4);
                uint32_t chars = 0;
                std::memcpy(&chars, buf.data() + o + 36, 4);
                s.executable = (chars & 0x20000000u) != 0;
                if (s.executable && s.rawSize >= 4096 && s.rawOff + s.rawSize <= buf.size()) {
                    s.entropy = detail::ShannonEntropy(buf.data() + s.rawOff, s.rawSize);
                    if (s.entropy > 7.2) {
                        res.capabilities.insert("high_entropy_packed");
                        res.warnings.push_back("Executable code section has high entropy (possibly packed/obfuscated).");
                        bumpRisk(RiskLevel::HighRisk);
                    }
                }
                sections.push_back(s);
            }

            size_t impOff = 0;
            if (importRva && detail::RvaToOffset(importRva, sections, impOff)) {
                for (size_t idx = 0; impOff + (idx + 1) * 20 <= buf.size(); ++idx) {
                    uint32_t origFirst = 0, nameRva = 0, firstThunk = 0;
                    std::memcpy(&origFirst, buf.data() + impOff + idx * 20 + 0, 4);
                    std::memcpy(&nameRva, buf.data() + impOff + idx * 20 + 12, 4);
                    std::memcpy(&firstThunk, buf.data() + impOff + idx * 20 + 16, 4);
                    if (origFirst == 0 && nameRva == 0 && firstThunk == 0) break;

                    size_t nameOff = 0;
                    if (detail::RvaToOffset(nameRva, sections, nameOff)) {
                        const std::string dll = detail::ToLowerAscii(detail::ReadCStr(buf, nameOff));
                        if (dll == "winhttp.dll" || dll == "wininet.dll" || dll == "urlmon.dll") {
                            res.capabilities.insert("network_http");
                            bumpRisk(RiskLevel::Caution);
                        } else if (dll == "ws2_32.dll" || dll == "wsock32.dll") {
                            res.capabilities.insert("network_sockets");
                            bumpRisk(RiskLevel::Caution);
                        }
                    }

                    const uint32_t thunkRva = origFirst ? origFirst : firstThunk;
                    size_t thunkOff = 0;
                    if (detail::RvaToOffset(thunkRva, sections, thunkOff)) {
                        const size_t step = isPe64 ? 8 : 4;
                        for (size_t p = thunkOff; p + step <= buf.size(); p += step) {
                            uint64_t val = 0;
                            std::memcpy(&val, buf.data() + p, step);
                            if (val == 0) break;
                            const bool isOrd = isPe64 ? ((val >> 63) != 0) : ((val >> 31) != 0);
                            if (isOrd) continue;
                            size_t hintOff = 0;
                            if (detail::RvaToOffset(static_cast<uint32_t>(val & 0x7FFFFFFFu), sections, hintOff)) {
                                const std::string fn = detail::ToLowerAscii(detail::ReadCStr(buf, hintOff + 2));
                                if (fn == "createprocessa" || fn == "createprocessw" ||
                                    fn == "shellexecutea" || fn == "shellexecutew" ||
                                    fn == "winexec" || fn == "system") {
                                    res.capabilities.insert("process_exec");
                                    res.warnings.push_back("Plugin imports process/shell execution API (" + fn + ").");
                                    bumpRisk(RiskLevel::HighRisk);
                                } else if (fn == "cryptunprotectdata" || fn == "credreada" || fn == "credreadw") {
                                    res.capabilities.insert("credential_access");
                                    res.warnings.push_back("Plugin imports credential/DPAPI API (" + fn + ").");
                                    bumpRisk(RiskLevel::HighRisk);
                                } else if (fn == "virtualallocex" || fn == "writeprocessmemory" || fn == "createremotethread") {
                                    res.capabilities.insert("memory_injection");
                                    res.warnings.push_back("Plugin imports cross-process memory API (" + fn + ").");
                                    bumpRisk(RiskLevel::HighRisk);
                                } else if (fn == "sendinput" || fn == "mouse_event" || fn == "keybd_event" ||
                                           fn == "postmessagea" || fn == "postmessagew" ||
                                           fn == "sendmessagea" || fn == "sendmessagew") {
                                    res.capabilities.insert("input_automation");
                                    res.warnings.push_back("Plugin can simulate mouse clicks / keyboard input (" + fn + ").");
                                    bumpRisk(RiskLevel::Caution);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    const bool hasNet = res.capabilities.count("network_http") || res.capabilities.count("network_sockets");
    if (hasNet) {
        detail::ExtractUrlsAndDomains(buf, res.domains, res.urls);
        if (detail::ContainsExactTokenAsciiOrUtf16(buf, "POST") ||
            detail::ContainsExactTokenAsciiOrUtf16(buf, "PUT")) {
            res.capabilities.insert("http_post_upload");
            res.warnings.push_back("Plugin sends external HTTP POST/PUT requests.");
            bumpRisk(RiskLevel::HighRisk);
        } else {
            res.warnings.push_back("Plugin makes external HTTP/HTTPS requests (read-only GET detected).");
        }
    }

    const std::array<std::string, 3> webhookSignatures = {
        std::string("discord") + ".com/api/webhooks",
        std::string("discordapp") + ".com/api/webhooks",
        std::string("api.telegram") + ".org/bot",
    };
    for (const auto& wh : webhookSignatures) {
        if (detail::ContainsSubstringCaseInsensitiveAscii(buf, wh)) {
            res.capabilities.insert("webhook_exfil");
            res.warnings.push_back("Plugin contains webhook endpoint: " + wh);
            bumpRisk(RiskLevel::Blocked);
        }
    }

    // --- 2. Merge server-side manifest verdict (VirusTotal + capability diff) ---
    bool blockByDefault = (res.riskLevel == RiskLevel::HighRisk || res.riskLevel == RiskLevel::Blocked);
    if (manifest.found && manifest.sha256 == res.sha256) {
        bumpRisk(manifest.riskLevel);
        for (const auto& c : manifest.capabilities) res.capabilities.insert(c);
        for (const auto& nc : manifest.newCapabilities) {
            res.warnings.push_back("NEW in this update: " + nc);
            if (nc == "http_post_upload" || nc == "process_exec" || nc == "credential_access") {
                blockByDefault = true;
            }
        }
        if (manifest.vtMalicious > 0) {
            res.warnings.push_back(
                "VirusTotal flagged " + std::to_string(manifest.vtMalicious) + "/" +
                std::to_string(manifest.vtTotalEngines) + " engines.");
            blockByDefault = true;
        }
        if (manifest.blockByDefault) blockByDefault = true;
    }

    // --- 3. Apply per-SHA-256 "Run at my own risk" consent ---
    res.consentAlreadyGranted = consentStore.IsApproved(pluginId, res.sha256);
    if (blockByDefault && !res.consentAlreadyGranted) {
        res.decision = LoadDecision::BlockRequireConsent;
    } else if (res.riskLevel == RiskLevel::Caution || (blockByDefault && res.consentAlreadyGranted)) {
        res.decision = LoadDecision::WarnAndAllow;
    } else {
        res.decision = LoadDecision::Allow;
    }

    return res;
}

inline const char* RiskLevelName(RiskLevel lvl) {
    switch (lvl) {
    case RiskLevel::Safe: return "SAFE";
    case RiskLevel::Caution: return "CAUTION";
    case RiskLevel::HighRisk: return "HIGH_RISK";
    case RiskLevel::Blocked: return "BLOCKED";
    }
    return "UNKNOWN";
}

inline const char* DecisionName(LoadDecision d) {
    switch (d) {
    case LoadDecision::Allow: return "ALLOW";
    case LoadDecision::WarnAndAllow: return "WARN_AND_ALLOW";
    case LoadDecision::BlockRequireConsent: return "BLOCK_REQUIRE_CONSENT";
    }
    return "UNKNOWN";
}

} // namespace poefixer::security
