// PluginGuard.cpp — POEFixer (SDK v6) Apple-style Plugin Security & Permissions Center (v2.0.0).
//
// Features:
//   * Master-Detail UI using POEFixer's native PluginUi kit + FontAwesome 6 icons
//   * Calm severity tiers (Safe / Network / Review / Critical) + approved state calming
//   * Twitter-style blue verified badge ([v VT Verified 0/70]) with local SHA-256 cache
//   * Per-site granular GET / POST rules table + SendInput / ShellExecute permissions
//   * Consent bound strictly to the exact DLL SHA-256 (auto-resets on updates)

#ifndef PLUGIN_EXPORTS
#define PLUGIN_EXPORTS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "imgui.h"
#include "IconsFontAwesome6.h"
#include "plugin_sdk/PluginSDK.h"
#include "plugin_sdk/PluginUi.h"
#include "../cpp/PluginSecurityGuard.h"
#include "../cpp/PluginPermissions.h"
#include "../cpp/VirusTotalClient.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

enum class UiSeverity {
    Safe = 0,       // Offline, no network / input / shell / dangerous APIs
    Info = 1,       // Read-only network (HTTP GET)
    Review = 2,     // Elevated permissions (HTTP POST, ShellExecute, SendInput)
    Critical = 3,   // Real threats (VT detections, webhooks, DPAPI, injection, packed)
};

enum class FilterMode {
    All = 0,
    Pending = 1,
    Network = 2,
};

struct FindingExplanation {
    UiSeverity severity;
    const char* icon;
    std::string title;
    std::string normalUse;
    std::string riskNote;
};

struct DomainAccess {
    bool allowGet = false;
    bool allowPost = false;
};

struct PluginPolicy {
    std::string approvedSha256;
    bool allowProcessExec = false;
    bool allowInputAutomation = false;
    bool allowHighRiskRun = false;
    std::map<std::string, DomainAccess> domainRules;
};

struct ScannedPlugin {
    std::string name;
    std::string relPath;
    std::filesystem::path fullPath;
    uintmax_t sizeBytes = 0;
    poefixer::security::EvaluationResult eval;
    UiSeverity uiSeverity = UiSeverity::Safe;
    std::vector<FindingExplanation> findings;
};

// --- Calm Apple-inspired dark palette ----------------------------------------
constexpr ImVec4 kColSafe     = ImVec4(0.28f, 0.80f, 0.52f, 1.0f); // Emerald
constexpr ImVec4 kColInfo     = ImVec4(0.40f, 0.75f, 0.96f, 1.0f); // Soft Sky
constexpr ImVec4 kColVerified = ImVec4(0.11f, 0.63f, 0.95f, 1.0f); // Twitter Blue #1DA1F2
constexpr ImVec4 kColReview   = ImVec4(0.95f, 0.72f, 0.25f, 1.0f); // Warm Amber
constexpr ImVec4 kColCritical = ImVec4(0.95f, 0.30f, 0.30f, 1.0f); // Soft Red
constexpr ImVec4 kColApproved = ImVec4(0.32f, 0.82f, 0.66f, 1.0f); // Calm Teal-Green
constexpr ImVec4 kColMuted    = ImVec4(0.62f, 0.66f, 0.72f, 1.0f);

ImVec4 SeverityColor(UiSeverity sev) {
    switch (sev) {
    case UiSeverity::Safe:     return kColSafe;
    case UiSeverity::Info:     return kColInfo;
    case UiSeverity::Review:   return kColReview;
    case UiSeverity::Critical: return kColCritical;
    }
    return kColMuted;
}

const char* SeverityLabel(UiSeverity sev) {
    switch (sev) {
    case UiSeverity::Safe:     return "SAFE · Offline";
    case UiSeverity::Info:     return "NETWORK · Read-only";
    case UiSeverity::Review:   return "REVIEW PERMISSIONS";
    case UiSeverity::Critical: return "CRITICAL RISK";
    }
    return "UNKNOWN";
}

// Draws a crisp rounded pill badge using ImDrawList (looks native in Dear ImGui).
void DrawPill(const char* text, const ImVec4& accent, float bgAlpha = 0.16f) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 pad(8.0f, 3.0f);
    const ImVec2 tsz = ImGui::CalcTextSize(text);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 end(pos.x + tsz.x + pad.x * 2.0f, pos.y + tsz.y + pad.y * 2.0f);

    const ImU32 bgCol = ImGui::ColorConvertFloat4ToU32(ImVec4(accent.x, accent.y, accent.z, bgAlpha));
    const ImU32 brCol = ImGui::ColorConvertFloat4ToU32(ImVec4(accent.x, accent.y, accent.z, 0.45f));
    const ImU32 txCol = ImGui::ColorConvertFloat4ToU32(accent);

    dl->AddRectFilled(pos, end, bgCol, 6.0f);
    dl->AddRect(pos, end, brCol, 6.0f, 0, 1.0f);
    dl->AddText(ImVec2(pos.x + pad.x, pos.y + pad.y), txCol, text);

    ImGui::Dummy(ImVec2(end.x - pos.x, end.y - pos.y));
}

std::string ShortSha(const std::string& sha) {
    if (sha.size() <= 16) return sha;
    return sha.substr(0, 8) + "..." + sha.substr(sha.size() - 8);
}

bool ContainsCaseInsensitive(const std::string& haystack, const char* needle) {
    if (!needle || !needle[0]) return true;
    std::string h = haystack, n = needle;
    for (char& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (char& c : n) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return h.find(n) != std::string::npos;
}

void BuildExplanations(ScannedPlugin& sp) {
    sp.findings.clear();
    sp.uiSeverity = UiSeverity::Safe;
    const auto& caps = sp.eval.capabilities;

    auto bump = [&](UiSeverity s) {
        if (static_cast<int>(s) > static_cast<int>(sp.uiSeverity)) sp.uiSeverity = s;
    };

    if (caps.count("webhook_exfil")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical, ICON_FA_TRIANGLE_EXCLAMATION,
            "Webhook endpoint detected (Discord / Telegram)",
            "Normal use: almost never needed in a local PoE overlay plugin.",
            "Risk: commonly used by info-stealers to exfiltrate data."
        });
    }
    if (caps.count("credential_access")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical, ICON_FA_LOCK,
            "Windows Credential / DPAPI access (CryptUnprotectData)",
            "Normal use: not needed by game plugins.",
            "Risk: can decrypt saved browser cookies, tokens, or Windows passwords."
        });
    }
    if (caps.count("memory_injection")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical, ICON_FA_TRIANGLE_EXCLAMATION,
            "Cross-process memory / injection API (WriteProcessMemory)",
            "Normal use: not needed — POEFixer SDK already provides safe game reads.",
            "Risk: can inject code into other running applications."
        });
    }
    if (caps.count("high_entropy_packed")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical, ICON_FA_TRIANGLE_EXCLAMATION,
            "Packed or obfuscated binary (high code entropy)",
            "Normal use: open-source MSVC plugins are not packed.",
            "Risk: hides real imports and strings from static inspection."
        });
    }
    if (caps.count("input_automation")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review, ICON_FA_COMPUTER_MOUSE,
            "Mouse & Keyboard Automation (SendInput / PostMessage)",
            "Normal use: clicking loot on the ground, stash actions, or hotkeys.",
            "Impact: can move mouse, pick up / drop / vendor / trade items, or press keys."
        });
    }
    if (caps.count("process_exec")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review, ICON_FA_TERMINAL,
            "OS Shell / Link Launch (ShellExecute / CreateProcess)",
            "Normal use: opening a build guide in your browser or opening a config folder.",
            "Impact: can also launch external programs — allow only for trusted plugins."
        });
    }
    if (caps.count("http_post_upload")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review, ICON_FA_UPLOAD,
            "External HTTP POST / PUT requests",
            "Normal use: GraphQL APIs or importing/exporting builds (e.g. pobb.in).",
            "Impact: can send data to external servers — allow POST only for specific sites below."
        });
    } else if (caps.count("network_http") || caps.count("network_sockets")) {
        bump(UiSeverity::Info);
        sp.findings.push_back({
            UiSeverity::Info, ICON_FA_GLOBE,
            "External HTTP GET requests (read-only)",
            "Normal use: fetching live prices (poe.ninja) or public game data.",
            "Impact: reads public web data; no POST upload verbs detected."
        });
    }
}

std::vector<std::string> EvaluatePolicyViolations(
    const ScannedPlugin& sp,
    const PluginPolicy& pol,
    const poefixer::security::VtScanResult& vt)
{
    std::vector<std::string> v;
    const auto& caps = sp.eval.capabilities;

    if (vt.completed && vt.malicious > 0) {
        if (!pol.allowHighRiskRun || pol.approvedSha256 != sp.eval.sha256) {
            v.push_back("VirusTotal flagged " + std::to_string(vt.malicious) + "/" +
                        std::to_string(vt.totalEngines) + " engines");
        }
    }
    if (caps.count("process_exec") && !pol.allowProcessExec) {
        v.push_back("Shell / Link launch (ShellExecute) not approved");
    }
    if (caps.count("input_automation") && !pol.allowInputAutomation) {
        v.push_back("Mouse / Keyboard automation (SendInput) not approved");
    }
    if (sp.uiSeverity == UiSeverity::Critical) {
        if (!pol.allowHighRiskRun || pol.approvedSha256 != sp.eval.sha256) {
            v.push_back("Critical risk requires explicit SHA-256 approval");
        }
    }

    const bool hasPost = caps.count("http_post_upload") > 0;
    bool anyPostAllowed = false;
    for (const auto& dom : sp.eval.domains) {
        auto it = pol.domainRules.find(dom);
        const bool getOk  = (it != pol.domainRules.end()) && it->second.allowGet;
        const bool postOk = (it != pol.domainRules.end()) && it->second.allowPost;
        if (!getOk) v.push_back("Site GET awaiting approval: " + dom);
        if (postOk) anyPostAllowed = true;
    }
    if (hasPost && !sp.eval.domains.empty() && !anyPostAllowed) {
        v.push_back("Enable POST for at least one trusted site (or keep blocked)");
    }
    return v;
}

} // namespace

class PluginGuardPlugin : public PluginSDK::Plugin {
public:
    ~PluginGuardPlugin() override {
        StopVtWorker();
    }

    const char* GetName() const override { return "PluginGuard"; }
    bool        WantsOverlay() const override { return false; }

    void OnEnable(bool /*isGameAttached*/) override {
        if (ctx()->ImGuiContext) {
            ImGui::SetCurrentContext(static_cast<ImGuiContext*>(ctx()->ImGuiContext));
        }
        LoadPolicies();
        LoadVtCache();
        m_scanned = false;
        ctx()->Log.Info("PluginGuard v2.0.0 enabled");
    }

    void OnDisable() override {
        StopVtWorker();
    }

    void SaveSettings() override {
        SavePolicies();
        SaveVtCache();
    }

    void DrawSettings() override {
        if (ctx()->ImGuiContext) {
            ImGui::SetCurrentContext(static_cast<ImGuiContext*>(ctx()->ImGuiContext));
        }

        if (!m_scanned) {
            ScanInstalledPlugins();
        }

        using namespace PluginUi;

        // Compute top-level counters
        int cSafe = 0, cReview = 0, cCritical = 0, cPending = 0, cVtVerified = 0;
        for (const auto& sp : m_results) {
            const auto vt = GetVtSnapshot(sp.eval.sha256);
            const bool vtFlag = vt.completed && vt.malicious > 0;
            if (vt.completed && vt.malicious == 0 && vt.totalEngines > 0) ++cVtVerified;

            if (vtFlag || sp.uiSeverity == UiSeverity::Critical) ++cCritical;
            else if (sp.uiSeverity == UiSeverity::Review) ++cReview;
            else ++cSafe;

            auto& pol = GetOrCreatePolicy(sp);
            if (!EvaluatePolicyViolations(sp, pol, vt).empty()) ++cPending;
        }

        // =====================================================================
        // 1. TOP HEADER BAR CARD
        // =====================================================================
        BeginCard("##pg_header");
        {
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(kColInfo, ICON_FA_SHIELD_HALVED "  Plugin Guard");
            ImGui::SameLine(0.0f, 12.0f);

            char buf[64];
            std::snprintf(buf, sizeof(buf), "%d Safe", cSafe);
            DrawPill(buf, kColSafe);
            ImGui::SameLine(0.0f, 6.0f);

            std::snprintf(buf, sizeof(buf), "%d Review", cReview);
            DrawPill(buf, cReview > 0 ? kColReview : kColMuted);
            ImGui::SameLine(0.0f, 6.0f);

            if (cCritical > 0) {
                std::snprintf(buf, sizeof(buf), "%d Critical", cCritical);
                DrawPill(buf, kColCritical);
                ImGui::SameLine(0.0f, 6.0f);
            }

            if (cVtVerified > 0) {
                std::snprintf(buf, sizeof(buf), ICON_FA_CIRCLE_CHECK " %d VT Verified", cVtVerified);
                DrawPill(buf, kColVerified);
                ImGui::SameLine(0.0f, 6.0f);
            }

            if (cPending > 0) {
                std::snprintf(buf, sizeof(buf), "%d Pending", cPending);
                DrawPill(buf, kColReview);
            } else {
                DrawPill(ICON_FA_CHECK " All Approved", kColApproved);
            }

            // Second row: clean action buttons
            ImGui::Spacing();
            if (ImGui::Button(ICON_FA_ROTATE "  Rescan")) {
                ScanInstalledPlugins();
                m_notice.clear();
            }
            ImGui::SameLine();

            const bool vtBusy = m_vtRunning.load();
            if (vtBusy) ImGui::BeginDisabled();
            if (ImGui::Button(vtBusy ? ICON_FA_ROTATE "  Checking VT..." : ICON_FA_CIRCLE_CHECK "  Check VirusTotal")) {
                StartVtBatchCheck();
            }
            if (vtBusy) ImGui::EndDisabled();
            ImGui::SameLine();

            if (ImGui::Button(m_showVtSettings ? ICON_FA_GEAR "  Hide VT Key" : ICON_FA_GEAR "  VT Settings")) {
                m_showVtSettings = !m_showVtSettings;
            }

            {
                std::lock_guard<std::mutex> lk(m_vtMutex);
                if (!m_vtStatusBanner.empty()) {
                    ImGui::SameLine();
                    ImGui::TextColored(kColInfo, "  %s", m_vtStatusBanner.c_str());
                } else if (!m_notice.empty()) {
                    ImGui::SameLine();
                    ImGui::TextColored(kColInfo, "  %s", m_notice.c_str());
                }
            }

            if (m_showVtSettings) {
                ImGui::Spacing();
                ImGui::Separator();
                ImGui::Spacing();
                ImGui::AlignTextToFramePadding();
                ImGui::TextUnformatted(ICON_FA_KEY " VirusTotal API Key:");
                ImGui::SameLine();
                ImGui::SetNextItemWidth(300.0f);
                if (ImGui::InputText("##vt_key", m_vtApiKeyBuf, sizeof(m_vtApiKeyBuf), ImGuiInputTextFlags_Password)) {
                    m_vtApiKey = m_vtApiKeyBuf;
                    SavePolicies();
                }
                Tip("Stored locally in config/policy.ini (never sent anywhere except www.virustotal.com).\n"
                    "Already-analyzed SHA-256 hashes are cached and skipped automatically.");
            }
        }
        EndCard();

        ImGui::Spacing();

        if (m_results.empty()) {
            BeginCard("##pg_empty");
            ImGui::TextDisabled("No plugin DLLs found in Plugins\\.");
            EndCard();
            return;
        }

        // Ensure valid selection
        if (m_selectedName.empty()) {
            m_selectedName = m_results[0].name;
        }

        const float availW = ImGui::GetContentRegionAvail().x;
        const bool sideBySide = (availW >= 620.0f);
        const float panelH = std::max(420.0f, ImGui::GetContentRegionAvail().y - 4.0f);

        // =====================================================================
        // 2. MASTER-DETAIL LAYOUT (Sidebar Left + Details Right)
        // =====================================================================
        if (sideBySide) {
            const float leftW = std::clamp(availW * 0.30f, 215.0f, 275.0f);
            ImGui::BeginChild("##pg_sidebar", ImVec2(leftW, panelH), ImGuiChildFlags_Borders);
            DrawSidebar();
            ImGui::EndChild();

            ImGui::SameLine(0.0f, 10.0f);

            ImGui::BeginChild("##pg_detail", ImVec2(0.0f, panelH), ImGuiChildFlags_None);
            DrawSelectedDetail();
            ImGui::EndChild();
        } else {
            // Narrow fallback: stacked
            ImGui::BeginChild("##pg_sidebar_narrow", ImVec2(0.0f, 180.0f), ImGuiChildFlags_Borders);
            DrawSidebar();
            ImGui::EndChild();
            ImGui::Spacing();
            DrawSelectedDetail();
        }
    }

private:
    void DrawSidebar() {
        // Search input
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputTextWithHint("##search", ICON_FA_MAGNIFYING_GLASS " Filter plugins...", m_searchBuf, sizeof(m_searchBuf));

        // Quick filter buttons
        ImGui::Spacing();
        auto filterBtn = [&](const char* lbl, FilterMode mode) {
            const bool active = (m_filter == mode);
            if (active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.18f, 0.45f, 0.72f, 0.85f));
            if (ImGui::SmallButton(lbl)) m_filter = mode;
            if (active) ImGui::PopStyleColor();
        };
        filterBtn("All", FilterMode::All);
        ImGui::SameLine();
        filterBtn("Pending", FilterMode::Pending);
        ImGui::SameLine();
        filterBtn("Network", FilterMode::Network);

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        ImDrawList* dl = ImGui::GetWindowDrawList();
        for (size_t i = 0; i < m_results.size(); ++i) {
            const auto& sp = m_results[i];
            if (!ContainsCaseInsensitive(sp.name, m_searchBuf)) continue;

            const auto vt = GetVtSnapshot(sp.eval.sha256);
            auto& pol = GetOrCreatePolicy(sp);
            const auto violations = EvaluatePolicyViolations(sp, pol, vt);
            const bool pending = !violations.empty();
            const bool hasNet = sp.eval.capabilities.count("network_http") || sp.eval.capabilities.count("network_sockets");

            if (m_filter == FilterMode::Pending && !pending) continue;
            if (m_filter == FilterMode::Network && !hasNet) continue;

            const bool selected = (sp.name == m_selectedName);
            const bool vtClean = vt.completed && vt.malicious == 0 && vt.totalEngines > 0;
            const bool vtFlag  = vt.completed && vt.malicious > 0;

            ImVec4 dotCol = vtFlag ? kColCritical : SeverityColor(sp.uiSeverity);
            if (!vtFlag && !pending && sp.uiSeverity == UiSeverity::Review) dotCol = kColApproved;

            ImGui::PushID(static_cast<int>(i));
            const ImVec2 rowStart = ImGui::GetCursorScreenPos();
            const float rowH = 38.0f;
            const float rowW = ImGui::GetContentRegionAvail().x;

            if (ImGui::Selectable("##row", selected, ImGuiSelectableFlags_None, ImVec2(rowW, rowH))) {
                m_selectedName = sp.name;
            }

            // Left accent bar when selected
            if (selected) {
                dl->AddRectFilled(
                    ImVec2(rowStart.x, rowStart.y + 3.0f),
                    ImVec2(rowStart.x + 3.5f, rowStart.y + rowH - 3.0f),
                    ImGui::ColorConvertFloat4ToU32(dotCol), 2.0f);
            }

            // Status dot
            dl->AddCircleFilled(
                ImVec2(rowStart.x + 14.0f, rowStart.y + 13.0f),
                4.0f, ImGui::ColorConvertFloat4ToU32(dotCol));

            // Plugin name
            dl->AddText(
                ImVec2(rowStart.x + 25.0f, rowStart.y + 5.0f),
                ImGui::GetColorU32(ImGuiCol_Text),
                sp.name.c_str());

            // Twitter blue checkmark on the right if VT verified
            if (vtClean) {
                const ImVec2 icSz = ImGui::CalcTextSize(ICON_FA_CIRCLE_CHECK);
                dl->AddText(
                    ImVec2(rowStart.x + rowW - icSz.x - 8.0f, rowStart.y + 6.0f),
                    ImGui::ColorConvertFloat4ToU32(kColVerified),
                    ICON_FA_CIRCLE_CHECK);
            } else if (vtFlag) {
                const ImVec2 icSz = ImGui::CalcTextSize(ICON_FA_TRIANGLE_EXCLAMATION);
                dl->AddText(
                    ImVec2(rowStart.x + rowW - icSz.x - 8.0f, rowStart.y + 6.0f),
                    ImGui::ColorConvertFloat4ToU32(kColCritical),
                    ICON_FA_TRIANGLE_EXCLAMATION);
            }

            // Subtitle (compact status)
            const char* sub = pending ? "Awaiting approval"
                : (sp.uiSeverity == UiSeverity::Safe ? "Offline · Safe"
                : (sp.uiSeverity == UiSeverity::Info ? "Read-only GET" : "Approved"));
            dl->AddText(
                ImVec2(rowStart.x + 25.0f, rowStart.y + 20.0f),
                ImGui::ColorConvertFloat4ToU32(pending ? kColReview : kColMuted),
                sub);

            ImGui::PopID();
        }
    }

    void DrawSelectedDetail() {
        const ScannedPlugin* selectedPtr = nullptr;
        for (const auto& sp : m_results) {
            if (sp.name == m_selectedName) {
                selectedPtr = &sp;
                break;
            }
        }
        if (!selectedPtr) selectedPtr = &m_results[0];
        const auto& item = *selectedPtr;

        auto& pol = GetOrCreatePolicy(item);
        const auto vt = GetVtSnapshot(item.eval.sha256);
        const auto violations = EvaluatePolicyViolations(item, pol, vt);
        const bool pending = !violations.empty();
        const bool vtClean = vt.completed && vt.malicious == 0 && vt.totalEngines > 0;
        const bool vtFlag  = vt.completed && vt.malicious > 0;
        const bool vtBusy  = m_vtRunning.load();

        bool dirty = false;

        using namespace PluginUi;

        // =====================================================================
        // HERO CARD: Name + Pills + VT Verified Badge + Compact SHA-256 Bar
        // =====================================================================
        BeginCard("##pg_hero");
        {
            ImGui::SetWindowFontScale(1.18f);
            ImGui::TextUnformatted(item.name.c_str());
            ImGui::SetWindowFontScale(1.0f);

            ImGui::SameLine(0.0f, 10.0f);
            if (vtFlag) {
                DrawPill(ICON_FA_TRIANGLE_EXCLAMATION " CRITICAL · VT Flagged", kColCritical);
            } else if (!pending && item.uiSeverity == UiSeverity::Review) {
                DrawPill(ICON_FA_CHECK " APPROVED", kColApproved);
            } else {
                DrawPill(SeverityLabel(item.uiSeverity), SeverityColor(item.uiSeverity));
            }

            if (vtClean) {
                ImGui::SameLine(0.0f, 6.0f);
                char vtBuf[64];
                std::snprintf(vtBuf, sizeof(vtBuf), ICON_FA_CIRCLE_CHECK " VT Verified %d/%d", vt.malicious, vt.totalEngines);
                DrawPill(vtBuf, kColVerified, 0.20f);
                if (ImGui::IsItemHovered()) {
                    ImGui::SetTooltip("VirusTotal verified clean (%d/%d engines) for this exact SHA-256.\n"
                                      "Action permissions below are still enforced separately.",
                                      vt.malicious, vt.totalEngines);
                }
            } else if (vtFlag) {
                ImGui::SameLine(0.0f, 6.0f);
                char vtBuf[64];
                std::snprintf(vtBuf, sizeof(vtBuf), ICON_FA_TRIANGLE_EXCLAMATION " VT %d/%d", vt.malicious, vt.totalEngines);
                DrawPill(vtBuf, kColCritical, 0.22f);
            } else if (!vt.statusText.empty()) {
                ImGui::SameLine(0.0f, 6.0f);
                char vtBuf[96];
                std::snprintf(vtBuf, sizeof(vtBuf), "VT: %s", vt.statusText.c_str());
                DrawPill(vtBuf, kColMuted);
            }

            ImGui::Spacing();
            const double kb = static_cast<double>(item.sizeBytes) / 1024.0;
            ImGui::TextDisabled("%s  ·  %.1f KB  ·  SHA-256: %s",
                item.relPath.c_str(), kb, ShortSha(item.eval.sha256).c_str());
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip("Full SHA-256:\n%s", item.eval.sha256.c_str());
            }

            ImGui::Spacing();
            if (ImGui::SmallButton(ICON_FA_COPY " Copy SHA-256")) {
                ImGui::SetClipboardText(item.eval.sha256.c_str());
                m_notice = "Copied SHA-256 for " + item.name;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton(ICON_FA_ARROW_UP_RIGHT_FROM_SQUARE " Copy VT URL")) {
                ImGui::SetClipboardText(item.eval.vtReportUrl.c_str());
                m_notice = "Copied VirusTotal URL for " + item.name;
            }
            ImGui::SameLine();
            if (vtBusy) ImGui::BeginDisabled();
            if (ImGui::SmallButton(vtClean ? ICON_FA_ROTATE " Re-check VT" : ICON_FA_CIRCLE_CHECK " Scan on VT")) {
                StartVtSingleCheck(item, vtClean);
            }
            if (vtBusy) ImGui::EndDisabled();
        }
        EndCard();

        ImGui::Spacing();

        // =====================================================================
        // CARD 1: WHAT THIS PLUGIN CAN DO (Calm Human Explanations)
        // =====================================================================
        BeginCard("##pg_findings");
        Heading(ICON_FA_SHIELD_HALVED, "Detected Capabilities",
                "Static PE32+ inspection performed without loading the DLL.\n"
                "Amber items are common in legitimate plugins and simply ask for your review.");
        if (item.findings.empty()) {
            ImGui::TextColored(kColSafe, ICON_FA_CHECK "  Offline plugin — no network, no mouse/keyboard automation, no shell APIs.");
        } else {
            for (size_t idx = 0; idx < item.findings.size(); ++idx) {
                const auto& f = item.findings[idx];
                if (idx > 0) {
                    ImGui::Spacing();
                    ImGui::Separator();
                    ImGui::Spacing();
                }
                const ImVec4 fc = (!pending && f.severity == UiSeverity::Review) ? kColApproved : SeverityColor(f.severity);
                ImGui::TextColored(fc, "%s  %s", f.icon, f.title.c_str());
                ImGui::Indent(20.0f);
                ImGui::TextWrapped("%s", f.normalUse.c_str());
                ImGui::PushStyleColor(ImGuiCol_Text, kColMuted);
                ImGui::TextWrapped("%s", f.riskNote.c_str());
                ImGui::PopStyleColor();
                ImGui::Unindent(20.0f);
            }
        }
        EndCard();

        // =====================================================================
        // CARD 2: PER-SITE GRANULAR GET / POST TABLE
        // =====================================================================
        const bool hasPost = item.eval.capabilities.count("http_post_upload") > 0;
        const bool hasExec = item.eval.capabilities.count("process_exec") > 0;
        const bool hasInput = item.eval.capabilities.count("input_automation") > 0;

        if (!item.eval.domains.empty()) {
            ImGui::Spacing();
            BeginCard("##pg_domains");
            Heading(ICON_FA_GLOBE, "Website Access Rules",
                    "Control GET (read-only) and POST (data upload) separately for each website.\n"
                    "If a future plugin update contacts a new domain, POEFixer will ask for approval again.");

            if (ImGui::SmallButton("Allow all GET")) {
                pol.approvedSha256 = item.eval.sha256;
                for (const auto& d : item.eval.domains) pol.domainRules[d].allowGet = true;
                dirty = true;
            }
            if (hasPost) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Deny all POST")) {
                    for (const auto& d : item.eval.domains) pol.domainRules[d].allowPost = false;
                    dirty = true;
                }
            }
            ImGui::Spacing();

            const int cols = hasPost ? 3 : 2;
            if (ImGui::BeginTable("##domains_tbl", cols,
                ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Site / Domain", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("GET (Read)", ImGuiTableColumnFlags_WidthFixed, 92.0f);
                if (hasPost) {
                    ImGui::TableSetupColumn("POST (Send)", ImGuiTableColumnFlags_WidthFixed, 96.0f);
                }
                ImGui::TableHeadersRow();

                int rowIdx = 0;
                for (const auto& dom : item.eval.domains) {
                    auto& rule = pol.domainRules[dom];
                    ImGui::TableNextRow();
                    ImGui::PushID(rowIdx++);

                    ImGui::TableSetColumnIndex(0);
                    ImGui::AlignTextToFramePadding();
                    ImGui::TextUnformatted(dom.c_str());

                    ImGui::TableSetColumnIndex(1);
                    if (ImGui::Checkbox("##get", &rule.allowGet)) {
                        pol.approvedSha256 = item.eval.sha256;
                        dirty = true;
                    }

                    if (hasPost) {
                        ImGui::TableSetColumnIndex(2);
                        if (ImGui::Checkbox("##post", &rule.allowPost)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }

                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            EndCard();
        }

        // =====================================================================
        // CARD 3: SYSTEM & INPUT PERMISSIONS + SHA-256 APPROVAL BAR
        // =====================================================================
        if (hasExec || hasInput || item.uiSeverity == UiSeverity::Review || item.uiSeverity == UiSeverity::Critical || vtFlag) {
            ImGui::Spacing();
            BeginCard("##pg_perms");
            Heading(ICON_FA_LOCK, "System & Input Permissions",
                    "Permissions are bound to this exact DLL SHA-256.\n"
                    "Any plugin update resets approval so new behavior is never hidden.");

            if (hasInput) {
                if (ImGui::Checkbox("Allow Mouse & Keyboard Automation (SendInput)", &pol.allowInputAutomation)) {
                    pol.approvedSha256 = item.eval.sha256;
                    dirty = true;
                }
                Tip("Allows clicking items on the ground, stash actions, or hotkeys.\n"
                    "Can also pick up, drop, vendor, or trade items.");
            }
            if (hasExec) {
                if (ImGui::Checkbox("Allow Shell / Link Launch (ShellExecute)", &pol.allowProcessExec)) {
                    pol.approvedSha256 = item.eval.sha256;
                    dirty = true;
                }
                Tip("Typically used to open build guide URLs in your browser or open a config folder.");
            }

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            if (pending) {
                const ImVec4 vcol = (vtFlag || item.uiSeverity == UiSeverity::Critical) ? kColCritical : kColReview;
                ImGui::TextColored(vcol, ICON_FA_TRIANGLE_EXCLAMATION "  Pending approval before auto-load:");
                for (const auto& v : violations) {
                    ImGui::BulletText("%s", v.c_str());
                }
                ImGui::Spacing();

                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.16f, 0.52f, 0.36f, 0.90f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.20f, 0.62f, 0.42f, 1.00f));
                if (ImGui::Button(ICON_FA_CHECK "  Approve for this version (SHA-256)")) {
                    pol.allowHighRiskRun = true;
                    pol.approvedSha256 = item.eval.sha256;
                    pol.allowProcessExec = true;
                    pol.allowInputAutomation = true;
                    for (const auto& d : item.eval.domains) {
                        pol.domainRules[d].allowGet = true;
                        if (hasPost && (d == "pobb.in" || d == "pastebin.com")) {
                            pol.domainRules[d].allowPost = true;
                        }
                    }
                    dirty = true;
                }
                ImGui::PopStyleColor(2);
            } else {
                ImGui::TextColored(kColApproved, ICON_FA_CHECK "  All permissions approved for SHA-256 %s",
                    ShortSha(item.eval.sha256).c_str());
                ImGui::SameLine();
                if (ImGui::SmallButton("Revoke")) {
                    pol.allowHighRiskRun = false;
                    pol.allowProcessExec = false;
                    pol.allowInputAutomation = false;
                    pol.approvedSha256.clear();
                    for (auto& [d, r] : pol.domainRules) {
                        r.allowGet = false;
                        r.allowPost = false;
                    }
                    dirty = true;
                }
            }
            EndCard();
        }

        if (dirty) {
            SavePolicies();
        }
    }

    poefixer::security::VtScanResult GetVtSnapshot(const std::string& sha256) const {
        std::lock_guard<std::mutex> lk(m_vtMutex);
        auto it = m_vtCache.find(sha256);
        return (it != m_vtCache.end()) ? it->second : poefixer::security::VtScanResult{};
    }

    PluginPolicy& GetOrCreatePolicy(const ScannedPlugin& sp) {
        auto it = m_policies.find(sp.name);
        if (it == m_policies.end()) {
            PluginPolicy pol;
            pol.approvedSha256 = sp.eval.sha256;
            for (const auto& d : sp.eval.domains) {
                DomainAccess da;
                da.allowGet = (d == "poe.ninja" || d == "poe2scout.com");
                da.allowPost = false;
                pol.domainRules[d] = da;
            }
            it = m_policies.emplace(sp.name, std::move(pol)).first;
        } else {
            auto& pol = it->second;
            for (const auto& d : sp.eval.domains) {
                if (pol.domainRules.find(d) == pol.domainRules.end()) {
                    pol.domainRules[d] = DomainAccess{ false, false };
                }
            }
        }
        return it->second;
    }

    std::filesystem::path PolicyFilePath() const { return DirectoryPath() / "config" / "policy.ini"; }
    std::filesystem::path VtCacheFilePath() const { return DirectoryPath() / "config" / "vt_cache.ini"; }

    void LoadPolicies() {
        m_policies.clear();
        std::ifstream in(PolicyFilePath());
        if (!in.is_open()) return;

        std::string line, current;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            if (line.front() == '[' && line.back() == ']') {
                current = line.substr(1, line.size() - 2);
                continue;
            }
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string k = line.substr(0, eq);
            const std::string v = line.substr(eq + 1);
            if (current == "__global__") {
                if (k == "vt_api_key") {
                    m_vtApiKey = v;
                    std::snprintf(m_vtApiKeyBuf, sizeof(m_vtApiKeyBuf), "%s", m_vtApiKey.c_str());
                }
                continue;
            }
            if (current.empty()) continue;
            auto& pol = m_policies[current];
            if (k == "sha256") pol.approvedSha256 = v;
            else if (k == "allow_process_exec") pol.allowProcessExec = (v == "1");
            else if (k == "allow_input_automation") pol.allowInputAutomation = (v == "1");
            else if (k == "allow_high_risk") pol.allowHighRiskRun = (v == "1");
            else if (k.rfind("domain_get:", 0) == 0) pol.domainRules[k.substr(11)].allowGet = (v == "1");
            else if (k.rfind("domain_post:", 0) == 0) pol.domainRules[k.substr(12)].allowPost = (v == "1");
        }
    }

    void SavePolicies() const {
        const auto p = PolicyFilePath();
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream out(p, std::ios::trunc);
        if (!out.is_open()) return;
        if (!m_vtApiKey.empty()) {
            out << "[__global__]\n";
            out << "vt_api_key=" << m_vtApiKey << "\n\n";
        }
        for (const auto& [name, pol] : m_policies) {
            out << "[" << name << "]\n";
            out << "sha256=" << pol.approvedSha256 << "\n";
            out << "allow_process_exec=" << (pol.allowProcessExec ? "1" : "0") << "\n";
            out << "allow_input_automation=" << (pol.allowInputAutomation ? "1" : "0") << "\n";
            out << "allow_high_risk=" << (pol.allowHighRiskRun ? "1" : "0") << "\n";
            for (const auto& [dom, rule] : pol.domainRules) {
                out << "domain_get:" << dom << "=" << (rule.allowGet ? "1" : "0") << "\n";
                out << "domain_post:" << dom << "=" << (rule.allowPost ? "1" : "0") << "\n";
            }
            out << "\n";
        }
    }

    void LoadVtCache() {
        std::lock_guard<std::mutex> lk(m_vtMutex);
        m_vtCache.clear();
        std::ifstream in(VtCacheFilePath());
        if (!in.is_open()) return;
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            std::istringstream iss(line);
            std::string sha, malS, suspS, totS;
            if (std::getline(iss, sha, '|') && std::getline(iss, malS, '|') &&
                std::getline(iss, suspS, '|') && std::getline(iss, totS, '|') && sha.size() == 64) {
                poefixer::security::VtScanResult r;
                r.checked = true;
                r.completed = true;
                r.malicious = std::atoi(malS.c_str());
                r.suspicious = std::atoi(suspS.c_str());
                r.totalEngines = std::atoi(totS.c_str());
                r.statusText = std::to_string(r.malicious) + "/" + std::to_string(r.totalEngines);
                m_vtCache[sha] = r;
            }
        }
    }

    void SaveVtCache() const {
        const auto p = VtCacheFilePath();
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream out(p, std::ios::trunc);
        if (!out.is_open()) return;
        std::lock_guard<std::mutex> lk(m_vtMutex);
        for (const auto& [sha, r] : m_vtCache) {
            if (r.completed && r.totalEngines > 0) {
                out << sha << '|' << r.malicious << '|' << r.suspicious << '|' << r.totalEngines << '\n';
            }
        }
    }

    void StopVtWorker() {
        m_vtStop.store(true);
        if (m_vtThread.joinable()) m_vtThread.join();
        m_vtRunning.store(false);
        m_vtStop.store(false);
    }

    struct VtJob {
        std::string name;
        std::filesystem::path fullPath;
        std::string sha256;
        bool forceRecheck = false;
    };

    void LaunchVtJobs(std::vector<VtJob> jobs) {
        if (m_vtApiKey.empty()) {
            m_showVtSettings = true;
            std::lock_guard<std::mutex> lk(m_vtMutex);
            m_vtStatusBanner = "Enter VirusTotal API key in VT Settings";
            return;
        }
        StopVtWorker();
        m_vtRunning.store(true);
        const std::string apiKey = m_vtApiKey;
        m_vtThread = std::thread([this, jobs = std::move(jobs), apiKey]() {
            int done = 0;
            const int total = static_cast<int>(jobs.size());
            for (const auto& job : jobs) {
                if (m_vtStop.load()) break;
                {
                    std::lock_guard<std::mutex> lk(m_vtMutex);
                    auto it = m_vtCache.find(job.sha256);
                    if (!job.forceRecheck && it != m_vtCache.end() && it->second.completed) {
                        ++done;
                        continue;
                    }
                    m_vtStatusBanner = "VT (" + std::to_string(done + 1) + "/" + std::to_string(total) + "): " + job.name + "...";
                }

                auto res = poefixer::security::CheckOrUploadVirusTotal(job.fullPath, job.sha256, apiKey, m_vtStop);
                {
                    std::lock_guard<std::mutex> lk(m_vtMutex);
                    m_vtCache[job.sha256] = res;
                }
                SaveVtCache();
                ++done;
            }
            {
                std::lock_guard<std::mutex> lk(m_vtMutex);
                m_vtStatusBanner = m_vtStop.load() ? "VT check cancelled" : "VT check complete";
            }
            m_vtRunning.store(false);
        });
    }

    void StartVtBatchCheck() {
        std::vector<VtJob> jobs;
        for (const auto& sp : m_results) {
            jobs.push_back({ sp.name, sp.fullPath, sp.eval.sha256, false });
        }
        LaunchVtJobs(std::move(jobs));
    }

    void StartVtSingleCheck(const ScannedPlugin& sp, bool forceRecheck) {
        LaunchVtJobs({ { sp.name, sp.fullPath, sp.eval.sha256, forceRecheck } });
    }

    void ScanInstalledPlugins() {
        m_results.clear();
        m_scanned = true;

        std::error_code ec;
        const std::filesystem::path pluginsRoot = DirectoryPath().parent_path();
        if (!std::filesystem::exists(pluginsRoot, ec)) return;

        poefixer::security::ConsentStore emptyConsent;
        poefixer::security::ManifestVerdict emptyManifest;

        for (const auto& dirEntry : std::filesystem::directory_iterator(pluginsRoot, ec)) {
            if (!dirEntry.is_directory(ec)) continue;
            for (const auto& fileEntry : std::filesystem::directory_iterator(dirEntry.path(), ec)) {
                if (!fileEntry.is_regular_file(ec)) continue;
                auto ext = fileEntry.path().extension().string();
                for (char& ch : ext) {
                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                }
                if (ext != ".dll") continue;

                ScannedPlugin sp;
                sp.name = fileEntry.path().stem().string();
                sp.relPath = dirEntry.path().filename().string() + "/" + fileEntry.path().filename().string();
                sp.fullPath = fileEntry.path();
                sp.sizeBytes = fileEntry.file_size(ec);
                sp.eval = poefixer::security::EvaluatePlugin(sp.name, fileEntry.path(), emptyManifest, emptyConsent);
                BuildExplanations(sp);
                m_results.push_back(std::move(sp));
            }
        }

        std::sort(m_results.begin(), m_results.end(), [](const ScannedPlugin& a, const ScannedPlugin& b) {
            if (a.uiSeverity != b.uiSeverity) {
                return static_cast<int>(a.uiSeverity) > static_cast<int>(b.uiSeverity);
            }
            return a.name < b.name;
        });

        if (!m_vtApiKey.empty() && !m_vtRunning.load()) {
            bool hasUncached = false;
            {
                std::lock_guard<std::mutex> lk(m_vtMutex);
                for (const auto& sp : m_results) {
                    auto it = m_vtCache.find(sp.eval.sha256);
                    if (it == m_vtCache.end() || !it->second.completed) {
                        hasUncached = true;
                        break;
                    }
                }
            }
            if (hasUncached) StartVtBatchCheck();
        }
    }

    bool m_scanned = false;
    bool m_showVtSettings = false;
    FilterMode m_filter = FilterMode::All;
    std::string m_selectedName;
    std::string m_notice;
    std::string m_vtApiKey;
    char m_vtApiKeyBuf[128] = {};
    char m_searchBuf[64] = {};
    std::vector<ScannedPlugin> m_results;
    std::map<std::string, PluginPolicy> m_policies;

    mutable std::mutex m_vtMutex;
    std::map<std::string, poefixer::security::VtScanResult> m_vtCache;
    std::string m_vtStatusBanner;
    std::atomic<bool> m_vtRunning{ false };
    std::atomic<bool> m_vtStop{ false };
    std::thread m_vtThread;
};

extern "C" PLUGIN_API PluginSDK::Plugin* CreatePlugin() {
    return new PluginGuardPlugin();
}

extern "C" PLUGIN_API void DestroyPlugin(PluginSDK::Plugin* p) {
    delete p;
}

POEFIXER_PLUGIN_INFO(
    "PluginGuard",
    "Plugin Guard",
    "2.0.0",
    "Aloq",
    "Apple-style security center: PE32+ audit, VT badges & per-site GET/POST rules.")
