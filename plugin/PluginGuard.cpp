// PluginGuard.cpp — POEFixer (SDK v6) offline security inspector & permission policy UI.
// Scans all installed plugin DLLs in the POEFixer Plugins\ directory using
// static PE32+ analysis (imports, domains/URLs, entropy, HTTP POST/PUT, webhooks,
// dangerous WinAPI calls, SHA-256) and presents calm, human-readable explanations
// plus per-plugin Apple-style access rules (saved to config/policy.ini).

#ifndef PLUGIN_EXPORTS
#define PLUGIN_EXPORTS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "imgui.h"
#include "plugin_sdk/PluginSDK.h"
#include "plugin_sdk/PluginUi.h"
#include "../cpp/PluginSecurityGuard.h"
#include "../cpp/PluginPermissions.h"
#include "../cpp/VirusTotalClient.h"

#include <algorithm>
#include <atomic>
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
    Safe = 0,       // Offline, no network / shell / dangerous APIs
    Info = 1,       // Read-only network (HTTP GET)
    Review = 2,     // Elevated permissions (HTTP POST, ShellExecute) — common in legit plugins, worth reviewing
    Critical = 3,   // Truly dangerous signals (webhooks, DPAPI/credentials, injection, packed/obfuscated)
};

struct FindingExplanation {
    UiSeverity severity;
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

ImVec4 SeverityColor(UiSeverity sev) {
    switch (sev) {
    case UiSeverity::Safe:     return ImVec4(0.32f, 0.82f, 0.52f, 1.0f); // calm green
    case UiSeverity::Info:     return ImVec4(0.45f, 0.78f, 0.96f, 1.0f); // calm blue
    case UiSeverity::Review:   return ImVec4(0.95f, 0.74f, 0.28f, 1.0f); // warm amber (not alarming red)
    case UiSeverity::Critical: return ImVec4(0.96f, 0.32f, 0.30f, 1.0f); // red only for real threats
    }
    return ImVec4(0.8f, 0.8f, 0.8f, 1.0f);
}

const char* SeverityLabel(UiSeverity sev) {
    switch (sev) {
    case UiSeverity::Safe:     return "SAFE (Offline)";
    case UiSeverity::Info:     return "NETWORK (Read-only)";
    case UiSeverity::Review:   return "REVIEW PERMISSIONS";
    case UiSeverity::Critical: return "CRITICAL RISK";
    }
    return "UNKNOWN";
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
            UiSeverity::Critical,
            "Webhook endpoint detected (Discord / Telegram)",
            "Normal use: almost never needed in a local PoE overlay plugin.",
            "Risk: commonly used by info-stealers to exfiltrate data."
        });
    }
    if (caps.count("credential_access")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical,
            "Windows Credential / DPAPI access (CryptUnprotectData / CredRead)",
            "Normal use: not needed by game plugins.",
            "Risk: can decrypt saved browser cookies, tokens, or Windows passwords."
        });
    }
    if (caps.count("memory_injection")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical,
            "Cross-process memory / injection API (WriteProcessMemory / CreateRemoteThread)",
            "Normal use: not needed — POEFixer SDK already provides safe game reads.",
            "Risk: can inject code into other running applications."
        });
    }
    if (caps.count("high_entropy_packed")) {
        bump(UiSeverity::Critical);
        sp.findings.push_back({
            UiSeverity::Critical,
            "Packed or obfuscated binary (high code section entropy)",
            "Normal use: open-source plugins compiled with MSVC are not packed.",
            "Risk: hides real imports and strings from static inspection."
        });
    }
    if (caps.count("input_automation")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review,
            "Mouse / Keyboard Input Automation (SendInput / PostMessage)",
            "Normal use: clicking loot on the ground, stash actions, or hotkeys.",
            "Impact: can move mouse, click/drop/vendor/trade items, or press keys — allow only if you trust the plugin."
        });
    }
    if (caps.count("process_exec")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review,
            "OS Shell / Launch API (ShellExecute / CreateProcess)",
            "Normal use: opening a build link in your browser or opening a config folder.",
            "Impact: can also launch external programs/scripts — allow only if you trust the plugin."
        });
    }
    if (caps.count("http_post_upload")) {
        bump(UiSeverity::Review);
        sp.findings.push_back({
            UiSeverity::Review,
            "External HTTP POST / PUT requests",
            "Normal use: querying GraphQL/web APIs or importing/exporting builds (e.g. pobb.in).",
            "Impact: can send data to external servers — review the allowed domains list below."
        });
    } else if (caps.count("network_http") || caps.count("network_sockets")) {
        bump(UiSeverity::Info);
        sp.findings.push_back({
            UiSeverity::Info,
            "External HTTP GET requests (read-only)",
            "Normal use: fetching live item prices (poe.ninja) or game/build data.",
            "Impact: reads public web data; no POST upload verbs detected."
        });
    }
}

std::vector<std::string> EvaluatePolicyViolations(const ScannedPlugin& sp, const PluginPolicy& pol) {
    std::vector<std::string> v;
    const auto& caps = sp.eval.capabilities;

    const bool hasPost = caps.count("http_post_upload") > 0;
    if (caps.count("process_exec") && !pol.allowProcessExec) {
        v.push_back("Shell / Link launch (ShellExecute) is not allowed yet");
    }
    if (caps.count("input_automation") && !pol.allowInputAutomation) {
        v.push_back("Mouse / Keyboard input automation (SendInput) is not allowed yet");
    }
    if (sp.uiSeverity == UiSeverity::Critical) {
        if (!pol.allowHighRiskRun || pol.approvedSha256 != sp.eval.sha256) {
            v.push_back("Critical risk requires explicit SHA-256 approval");
        }
    }
    bool anyPostAllowed = false;
    for (const auto& dom : sp.eval.domains) {
        auto it = pol.domainRules.find(dom);
        const bool getOk  = (it != pol.domainRules.end()) && it->second.allowGet;
        const bool postOk = (it != pol.domainRules.end()) && it->second.allowPost;
        if (!getOk) {
            v.push_back("Site GET awaiting approval: " + dom);
        }
        if (postOk) anyPostAllowed = true;
    }
    if (hasPost && !sp.eval.domains.empty() && !anyPostAllowed) {
        v.push_back("Plugin uses HTTP POST — allow POST for at least one site above (or review)");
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
        ctx()->Log.Info("PluginGuard enabled");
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

        int countSafe = 0, countReview = 0, countCritical = 0, countPending = 0;
        for (const auto& item : m_results) {
            if (item.uiSeverity == UiSeverity::Safe || item.uiSeverity == UiSeverity::Info) ++countSafe;
            else if (item.uiSeverity == UiSeverity::Review) ++countReview;
            else ++countCritical;

            auto& pol = GetOrCreatePolicy(item);
            if (!EvaluatePolicyViolations(item, pol).empty()) ++countPending;
        }

        if (ImGui::Button("Rescan Plugins")) {
            ScanInstalledPlugins();
            m_notice.clear();
        }
        ImGui::SameLine();
        if (ImGui::Button("Save Rules")) {
            SavePolicies();
            SaveVtCache();
            m_notice = "Rules saved to config/policy.ini";
        }
        ImGui::SameLine();
        const bool vtBusy = m_vtRunning.load();
        if (vtBusy) ImGui::BeginDisabled();
        if (ImGui::Button(vtBusy ? "Checking VirusTotal..." : "Check VirusTotal")) {
            StartVtBatchCheck();
        }
        if (vtBusy) ImGui::EndDisabled();

        ImGui::SameLine();
        ImGui::TextDisabled("Scanned %d:", static_cast<int>(m_results.size()));
        ImGui::SameLine();
        ImGui::TextColored(SeverityColor(UiSeverity::Safe), "%d Safe/Info", countSafe);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(SeverityColor(UiSeverity::Review), "%d Review", countReview);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(SeverityColor(UiSeverity::Critical), "%d Critical", countCritical);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(
            countPending > 0 ? SeverityColor(UiSeverity::Review) : SeverityColor(UiSeverity::Safe),
            "%d Pending Approval", countPending);

        if (!m_notice.empty()) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), " [%s]", m_notice.c_str());
        }

        // Optional local VirusTotal API key (never hardcoded; skips already-analyzed SHA-256)
        ImGui::SetNextItemWidth(340.0f);
        if (ImGui::InputText("VirusTotal API Key (optional, saved locally)", m_vtApiKeyBuf, sizeof(m_vtApiKeyBuf), ImGuiInputTextFlags_Password)) {
            m_vtApiKey = m_vtApiKeyBuf;
            SavePolicies();
        }
        {
            std::lock_guard<std::mutex> lk(m_vtMutex);
            if (!m_vtStatusBanner.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), "%s", m_vtStatusBanner.c_str());
            }
        }

        ImGui::TextDisabled(
            "VT checkmark verifies the file against antivirus engines; action permissions (sites / POST / SendInput) are always controlled separately.");
        ImGui::Separator();

        bool dirty = false;
        for (size_t i = 0; i < m_results.size(); ++i) {
            const auto& item = m_results[i];
            auto& pol = GetOrCreatePolicy(item);
            const auto violations = EvaluatePolicyViolations(item, pol);
            const bool pendingApproval = !violations.empty();

            poefixer::security::VtScanResult vtRes;
            {
                std::lock_guard<std::mutex> lk(m_vtMutex);
                auto vtit = m_vtCache.find(item.eval.sha256);
                if (vtit != m_vtCache.end()) vtRes = vtit->second;
            }
            const bool vtClean = vtRes.completed && vtRes.malicious == 0 && vtRes.totalEngines > 0;
            const bool vtFlagged = vtRes.completed && vtRes.malicious > 0;

            ImVec4 headerCol = vtFlagged ? SeverityColor(UiSeverity::Critical) : SeverityColor(item.uiSeverity);
            if (!vtFlagged && !pendingApproval && item.uiSeverity == UiSeverity::Review) {
                headerCol = ImVec4(0.35f, 0.82f, 0.65f, 1.0f);
            }

            ImGui::PushID(static_cast<int>(i));

            std::string header = item.name + "  —  " + SeverityLabel(item.uiSeverity);
            header += pendingApproval ? "  [AWAITING APPROVAL]" : "  [ALLOWED]";

            ImGui::PushStyleColor(ImGuiCol_Text, headerCol);
            const bool open = ImGui::TreeNodeEx("##node", ImGuiTreeNodeFlags_DefaultOpen, "%s", header.c_str());
            ImGui::PopStyleColor();

            // Twitter-style blue verified badge next to header when VirusTotal confirmed 0 detections
            if (vtClean) {
                ImGui::SameLine();
                ImGui::TextColored(ImVec4(0.18f, 0.68f, 1.00f, 1.0f), " [v VT Verified %d/%d]",
                    vtRes.malicious, vtRes.totalEngines);
                if (ImGui::IsItemHovered()) {
                    ImGui::SetTooltip("VirusTotal verified clean (%d/%d engines) for this exact SHA-256.\nAction permissions below are still enforced separately.",
                        vtRes.malicious, vtRes.totalEngines);
                }
            } else if (vtFlagged) {
                ImGui::SameLine();
                ImGui::TextColored(SeverityColor(UiSeverity::Critical), " [! VT FLAGGED %d/%d]",
                    vtRes.malicious, vtRes.totalEngines);
            } else if (!vtRes.statusText.empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled(" [VT: %s]", vtRes.statusText.c_str());
            }

            if (open) {
                const double kb = static_cast<double>(item.sizeBytes) / 1024.0;
                ImGui::TextDisabled("File: %s (%.1f KB)  |  SHA-256: %s",
                    item.relPath.c_str(), kb, item.eval.sha256.c_str());

                if (ImGui::SmallButton("Copy SHA-256")) {
                    ImGui::SetClipboardText(item.eval.sha256.c_str());
                    m_notice = "Copied SHA-256 for " + item.name;
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Copy VirusTotal URL")) {
                    ImGui::SetClipboardText(item.eval.vtReportUrl.c_str());
                    m_notice = "Copied VT link for " + item.name;
                }
                ImGui::SameLine();
                if (vtBusy) ImGui::BeginDisabled();
                if (ImGui::SmallButton(vtClean ? "Re-check VT" : "Scan on VT")) {
                    StartVtSingleCheck(item, vtClean);
                }
                if (vtBusy) ImGui::EndDisabled();

                // 1. Plain-language explanations of what was found and what it means
                if (item.findings.empty()) {
                    ImGui::TextColored(SeverityColor(UiSeverity::Safe),
                        "  Offline plugin: no network imports, no shell/process APIs.");
                } else {
                    for (const auto& f : item.findings) {
                        const ImVec4 fc = (!pendingApproval && f.severity == UiSeverity::Review)
                            ? ImVec4(0.75f, 0.82f, 0.88f, 1.0f)
                            : SeverityColor(f.severity);
                        ImGui::TextColored(fc, "  * %s", f.title.c_str());
                        ImGui::Indent(16.0f);
                        ImGui::TextDisabled("%s", f.normalUse.c_str());
                        ImGui::TextDisabled("%s", f.riskNote.c_str());
                        ImGui::Unindent(16.0f);
                    }
                }

                const bool hasPost = item.eval.capabilities.count("http_post_upload") > 0;
                const bool hasExec = item.eval.capabilities.count("process_exec") > 0;
                const bool hasInput = item.eval.capabilities.count("input_automation") > 0;

                // 2. Per-site granular GET / POST table
                if (!item.eval.domains.empty()) {
                    ImGui::Spacing();
                    ImGui::Text("  External sites found in DLL (per-site GET / POST rules):");
                    ImGui::Indent(16.0f);
                    const int cols = hasPost ? 3 : 2;
                    if (ImGui::BeginTable("##domains_tbl", cols,
                        ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit)) {
                        ImGui::TableSetupColumn("Site / Domain", ImGuiTableColumnFlags_WidthFixed, 220.0f);
                        ImGui::TableSetupColumn("GET (Read)", ImGuiTableColumnFlags_WidthFixed, 95.0f);
                        if (hasPost) {
                            ImGui::TableSetupColumn("POST (Send)", ImGuiTableColumnFlags_WidthFixed, 105.0f);
                        }
                        ImGui::TableHeadersRow();

                        int rowIdx = 0;
                        for (const auto& dom : item.eval.domains) {
                            auto& rule = pol.domainRules[dom];
                            ImGui::TableNextRow();
                            ImGui::PushID(rowIdx++);

                            ImGui::TableSetColumnIndex(0);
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
                    ImGui::Unindent(16.0f);
                }

                // 3. System-level permissions (bound to current SHA-256)
                if (hasExec || hasInput || item.uiSeverity == UiSeverity::Review || item.uiSeverity == UiSeverity::Critical) {
                    ImGui::Spacing();
                    ImGui::Text("  System & input permissions (bound to current SHA-256):");
                    ImGui::Indent(16.0f);
                    if (hasInput) {
                        if (ImGui::Checkbox("Allow Mouse / Keyboard Automation (SendInput — click/pick/drop items)", &pol.allowInputAutomation)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }
                    if (hasExec) {
                        if (ImGui::Checkbox("Allow Shell / Link Launch (open browser links or files)", &pol.allowProcessExec)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }
                    if (item.uiSeverity == UiSeverity::Review || item.uiSeverity == UiSeverity::Critical) {
                        bool allApproved = !pendingApproval && (pol.approvedSha256 == item.eval.sha256);
                        if (ImGui::Checkbox("Approve permissions for this exact version (SHA-256)", &allApproved)) {
                            pol.allowHighRiskRun = allApproved;
                            pol.approvedSha256 = allApproved ? item.eval.sha256 : "";
                            pol.allowProcessExec = allApproved;
                            pol.allowInputAutomation = allApproved;
                            for (const auto& d : item.eval.domains) {
                                pol.domainRules[d].allowGet = allApproved;
                                if (!allApproved) pol.domainRules[d].allowPost = false;
                                else if (hasPost && (d == "pobb.in" || d == "pastebin.com")) pol.domainRules[d].allowPost = true;
                            }
                            dirty = true;
                        }
                    }
                    ImGui::Unindent(16.0f);
                }

                // 4. Policy summary when items are still awaiting approval
                if (pendingApproval) {
                    ImGui::Spacing();
                    const ImVec4 vcol = (item.uiSeverity == UiSeverity::Critical)
                        ? SeverityColor(UiSeverity::Critical)
                        : SeverityColor(UiSeverity::Review);
                    ImGui::TextColored(vcol, "  Waiting for your approval before auto-load:");
                    for (const auto& v : violations) {
                        ImGui::TextColored(vcol, "    - %s", v.c_str());
                    }
                }

                ImGui::Spacing();
                ImGui::TreePop();
            }

            ImGui::PopID();
        }

        if (dirty) {
            SavePolicies();
        }
    }

private:
    PluginPolicy& GetOrCreatePolicy(const ScannedPlugin& sp) {
        auto it = m_policies.find(sp.name);
        if (it == m_policies.end()) {
            PluginPolicy pol;
            pol.approvedSha256 = sp.eval.sha256;
            pol.allowProcessExec = false;
            pol.allowHighRiskRun = false;
            for (const auto& d : sp.eval.domains) {
                DomainAccess da;
                da.allowGet = (d == "poe.ninja" || d == "poe2scout.com");
                da.allowPost = false; // POST is always opt-in per specific site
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

    std::filesystem::path PolicyFilePath() const {
        return DirectoryPath() / "config" / "policy.ini";
    }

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
            else if (k.rfind("domain_get:", 0) == 0) {
                pol.domainRules[k.substr(11)].allowGet = (v == "1");
            } else if (k.rfind("domain_post:", 0) == 0) {
                pol.domainRules[k.substr(12)].allowPost = (v == "1");
            }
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

        // Auto-check uncached DLLs on VirusTotal in the background if a local API key is configured.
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
            if (hasUncached) {
                StartVtBatchCheck();
            }
        }
    }

    std::filesystem::path VtCacheFilePath() const {
        return DirectoryPath() / "config" / "vt_cache.ini";
    }

    void LoadVtCache() {
        std::lock_guard<std::mutex> lk(m_vtMutex);
        m_vtCache.clear();
        std::ifstream in(VtCacheFilePath());
        if (!in.is_open()) return;
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            // Format: sha256|malicious|suspicious|total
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
            std::lock_guard<std::mutex> lk(m_vtMutex);
            m_vtStatusBanner = "Enter VirusTotal API key first";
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
                        continue; // Already analyzed -> skip!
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

    bool m_scanned = false;
    std::string m_notice;
    std::string m_vtApiKey;
    char m_vtApiKeyBuf[128] = {};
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
    "1.5.0",
    "Aloq",
    "PE32+ security inspector, VirusTotal verified badges, and per-site permissions.")
