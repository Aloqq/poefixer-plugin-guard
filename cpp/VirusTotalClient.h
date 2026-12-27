#pragma once
// Lightweight Windows WinHTTP VirusTotal v3 client (header-only, zero external deps).
// Link against: winhttp.lib
//
// Flow per DLL SHA-256:
//   1. Caller checks local SHA-256 cache first -> skips API if already analyzed.
//   2. GET /api/v3/files/{sha256} -> if 200 OK, parses last_analysis_stats and skips upload.
//   3. If 404 Not Found -> POST /api/v3/files (multipart/form-data), polls /api/v3/analyses/{id}.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "winhttp.lib")

namespace poefixer::security {

struct VtScanResult {
    bool checked = false;
    bool completed = false;
    int malicious = 0;
    int suspicious = 0;
    int totalEngines = 0;
    std::string statusText; // e.g. "0/70", "Queued", "Rate limited (429)", etc.
};

namespace vt_detail {

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

inline int ExtractJsonIntAfter(const std::string& json, size_t startPos, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    auto p = json.find(needle, startPos);
    if (p == std::string::npos) return 0;
    p = json.find(':', p + needle.size());
    if (p == std::string::npos) return 0;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) ++p;
    int val = 0;
    while (p < json.size() && json[p] >= '0' && json[p] <= '9') {
        val = val * 10 + (json[p] - '0');
        ++p;
    }
    return val;
}

inline std::string ExtractJsonStringAfter(const std::string& json, size_t startPos, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    auto p = json.find(needle, startPos);
    if (p == std::string::npos) return {};
    p = json.find(':', p + needle.size());
    if (p == std::string::npos) return {};
    p = json.find('"', p + 1);
    if (p == std::string::npos) return {};
    auto end = json.find('"', p + 1);
    if (end == std::string::npos) return {};
    return json.substr(p + 1, end - p - 1);
}

inline bool HttpCall(
    const wchar_t* method,
    const std::wstring& path,
    const std::string& apiKey,
    const std::string& extraHeaders,
    const void* body,
    DWORD bodyLen,
    DWORD& outStatus,
    std::string& outBody)
{
    outStatus = 0;
    outBody.clear();

    HINTERNET hSession = WinHttpOpen(
        L"POEFixer-PluginGuard/1.5",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!hSession) return false;

    WinHttpSetTimeouts(hSession, 8000, 10000, 30000, 30000);

    HINTERNET hConnect = WinHttpConnect(hSession, L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(
        hConnect,
        method,
        path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::string hdrs = "x-apikey: " + apiKey + "\r\nAccept: application/json\r\n" + extraHeaders;
    std::wstring wHdrs = Utf8ToWide(hdrs);

    BOOL ok = WinHttpSendRequest(
        hReq,
        wHdrs.c_str(),
        static_cast<DWORD>(wHdrs.size()),
        const_cast<void*>(body),
        bodyLen,
        bodyLen,
        0);

    if (ok) ok = WinHttpReceiveResponse(hReq, nullptr);
    if (ok) {
        DWORD sz = sizeof(outStatus);
        WinHttpQueryHeaders(
            hReq,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &outStatus,
            &sz,
            WINHTTP_NO_HEADER_INDEX);

        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            const size_t prev = outBody.size();
            outBody.resize(prev + avail);
            DWORD read = 0;
            if (!WinHttpReadData(hReq, outBody.data() + prev, avail, &read)) {
                outBody.resize(prev);
                break;
            }
            outBody.resize(prev + read);
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok != FALSE;
}

inline bool ParseStatsBlock(const std::string& json, const char* blockName, VtScanResult& out) {
    const std::string key = std::string("\"") + blockName + "\"";
    const auto pos = json.find(key);
    if (pos == std::string::npos) return false;
    const int mal = ExtractJsonIntAfter(json, pos, "malicious");
    const int susp = ExtractJsonIntAfter(json, pos, "suspicious");
    const int undet = ExtractJsonIntAfter(json, pos, "undetected");
    const int harm = ExtractJsonIntAfter(json, pos, "harmless");
    const int total = mal + susp + undet + harm;
    if (total <= 0) return false;
    out.checked = true;
    out.completed = true;
    out.malicious = mal;
    out.suspicious = susp;
    out.totalEngines = total;
    out.statusText = std::to_string(mal) + "/" + std::to_string(total);
    return true;
}

} // namespace vt_detail

inline VtScanResult CheckOrUploadVirusTotal(
    const std::filesystem::path& dllPath,
    const std::string& sha256,
    const std::string& apiKey,
    const std::atomic<bool>& stopRequested)
{
    VtScanResult res;
    if (apiKey.empty() || sha256.size() != 64) {
        res.statusText = "No API key";
        return res;
    }

    // 1. Lookup existing report by SHA-256 (skips upload if already analyzed!)
    DWORD status = 0;
    std::string body;
    const std::wstring getPath = L"/api/v3/files/" + vt_detail::Utf8ToWide(sha256);
    if (!vt_detail::HttpCall(L"GET", getPath, apiKey, "", nullptr, 0, status, body)) {
        res.statusText = "Network error";
        return res;
    }

    if (status == 200) {
        if (vt_detail::ParseStatsBlock(body, "last_analysis_stats", res)) {
            return res;
        }
        res.checked = true;
        res.statusText = "Queued on VT";
        return res;
    }
    if (status == 401 || status == 403) {
        res.statusText = "Invalid VT API key";
        return res;
    }
    if (status == 429) {
        res.statusText = "VT rate limit (429) — retry in 1 min";
        return res;
    }
    if (status != 404) {
        res.statusText = "VT HTTP " + std::to_string(status);
        return res;
    }

    // 2. HTTP 404 -> file not yet on VT; upload DLL via multipart/form-data
    std::ifstream in(dllPath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        res.statusText = "Cannot read DLL";
        return res;
    }
    const auto sz = static_cast<size_t>(in.tellg());
    if (sz > 31 * 1024 * 1024) {
        res.statusText = "File > 31 MB";
        return res;
    }
    in.seekg(0);
    std::string fileBytes(sz, '\0');
    in.read(fileBytes.data(), static_cast<std::streamsize>(sz));
    in.close();

    const std::string boundary = "----POEFixerGuardVTBoundary987654";
    const std::string fname = dllPath.filename().string();
    std::string payload;
    payload.reserve(sz + 512);
    payload += "--" + boundary + "\r\n";
    payload += "Content-Disposition: form-data; name=\"file\"; filename=\"" + fname + "\"\r\n";
    payload += "Content-Type: application/octet-stream\r\n\r\n";
    payload += fileBytes;
    payload += "\r\n--" + boundary + "--\r\n";

    const std::string extraHdr = "Content-Type: multipart/form-data; boundary=" + boundary + "\r\n";
    DWORD upStatus = 0;
    std::string upBody;
    if (!vt_detail::HttpCall(L"POST", L"/api/v3/files", apiKey, extraHdr, payload.data(), static_cast<DWORD>(payload.size()), upStatus, upBody)) {
        res.statusText = "Upload failed";
        return res;
    }
    if (upStatus == 429) {
        res.statusText = "VT rate limit (429)";
        return res;
    }
    if (upStatus != 200) {
        res.statusText = "Upload HTTP " + std::to_string(upStatus);
        return res;
    }

    const std::string analysisId = vt_detail::ExtractJsonStringAfter(upBody, 0, "id");
    res.checked = true;
    res.statusText = "Uploaded (analyzing...)";
    if (analysisId.empty()) return res;

    // 3. Poll analysis briefly (up to 60s, polite 15s interval for free tier 4 req/min)
    const std::wstring pollPath = L"/api/v3/analyses/" + vt_detail::Utf8ToWide(analysisId);
    for (int attempt = 0; attempt < 4 && !stopRequested.load(); ++attempt) {
        for (int s = 0; s < 15 && !stopRequested.load(); ++s) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (stopRequested.load()) break;

        DWORD pStatus = 0;
        std::string pBody;
        if (vt_detail::HttpCall(L"GET", pollPath, apiKey, "", nullptr, 0, pStatus, pBody) && pStatus == 200) {
            const std::string st = vt_detail::ExtractJsonStringAfter(pBody, 0, "status");
            if (st == "completed") {
                if (vt_detail::ParseStatsBlock(pBody, "stats", res)) {
                    return res;
                }
            }
        }
    }

    res.statusText = "Queued (click Check again in 30s)";
    return res;
}

} // namespace poefixer::security
