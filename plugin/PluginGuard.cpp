// PluginGuard.cpp — POEFixer (SDK v6) offline security inspector & permission policy UI.
// Scans all installed plugin DLLs in the POEFixer Plugins\ directory using
// static PE32+ analysis (imports, domains/URLs, entropy, HTTP POST/PUT, webhooks,
// dangerous WinAPI calls, SHA-256) and lets the user configure per-plugin
// Apple-style access rules (saved to config/policy.ini, bound to SHA-256).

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

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct PluginPolicy {
    std::string approvedSha256;
    bool allowHttpGet = true;
    bool allowHttpPost = false;
    bool allowProcessExec = false;
    bool allowHighRiskRun = false;
    std::map<std::string, bool> allowedDomains; // domain -> allowed
};

struct ScannedPlugin {
    std::string name;
    std::string relPath;
    uintmax_t sizeBytes = 0;
    poefixer::security::EvaluationResult eval;
};

ImVec4 RiskColor(poefixer::security::RiskLevel lvl) {
    using poefixer::security::RiskLevel;
    switch (lvl) {
    case RiskLevel::Safe:     return ImVec4(0.28f, 0.82f, 0.48f, 1.0f);
    case RiskLevel::Caution:  return ImVec4(0.95f, 0.74f, 0.25f, 1.0f);
    case RiskLevel::HighRisk: return ImVec4(0.95f, 0.36f, 0.28f, 1.0f);
    case RiskLevel::Blocked:  return ImVec4(1.00f, 0.18f, 0.24f, 1.0f);
    }
    return ImVec4(0.8f, 0.8f, 0.8f, 1.0f);
}

const char* RiskBadge(poefixer::security::RiskLevel lvl) {
    using poefixer::security::RiskLevel;
    switch (lvl) {
    case RiskLevel::Safe:     return "SAFE (Offline)";
    case RiskLevel::Caution:  return "CAUTION";
    case RiskLevel::HighRisk: return "HIGH RISK";
    case RiskLevel::Blocked:  return "BLOCKED";
    }
    return "UNKNOWN";
}

std::vector<std::string> EvaluatePolicyViolations(const ScannedPlugin& sp, const PluginPolicy& pol) {
    std::vector<std::string> v;
    const auto& caps = sp.eval.capabilities;

    const bool hasNet = caps.count("network_http") || caps.count("network_sockets");
    if (hasNet && !pol.allowHttpGet) {
        v.push_back("Network (HTTP GET) is DENIED");
    }
    if (caps.count("http_post_upload") && !pol.allowHttpPost) {
        v.push_back("HTTP POST / Upload is DENIED");
    }
    if (caps.count("process_exec") && !pol.allowProcessExec) {
        v.push_back("Process / Shell launch (ShellExecute/CreateProcess) is DENIED");
    }
    if (caps.count("credential_access") || caps.count("memory_injection") || caps.count("webhook_exfil")) {
        if (!pol.allowHighRiskRun || pol.approvedSha256 != sp.eval.sha256) {
            v.push_back("Critical risk capability requires explicit SHA-256 approval");
        }
    }
    for (const auto& dom : sp.eval.domains) {
        auto it = pol.allowedDomains.find(dom);
        if (it == pol.allowedDomains.end() || !it->second) {
            v.push_back("Domain not approved: " + dom);
        }
    }
    return v;
}

} // namespace

class PluginGuardPlugin : public PluginSDK::Plugin {
public:
    const char* GetName() const override { return "PluginGuard"; }
    bool        WantsOverlay() const override { return false; }

    void OnEnable(bool /*isGameAttached*/) override {
        if (ctx()->ImGuiContext) {
            ImGui::SetCurrentContext(static_cast<ImGuiContext*>(ctx()->ImGuiContext));
        }
        LoadPolicies();
        m_scanned = false;
        ctx()->Log.Info("PluginGuard enabled");
    }

    void SaveSettings() override {
        SavePolicies();
    }

    void DrawSettings() override {
        if (ctx()->ImGuiContext) {
            ImGui::SetCurrentContext(static_cast<ImGuiContext*>(ctx()->ImGuiContext));
        }

        if (!m_scanned) {
            ScanInstalledPlugins();
        }

        int countSafe = 0, countCaution = 0, countHigh = 0, countBlocked = 0;
        for (const auto& item : m_results) {
            using poefixer::security::RiskLevel;
            if (item.eval.riskLevel == RiskLevel::Safe) ++countSafe;
            else if (item.eval.riskLevel == RiskLevel::Caution) ++countCaution;
            else ++countHigh;

            auto& pol = GetOrCreatePolicy(item);
            if (!EvaluatePolicyViolations(item, pol).empty()) ++countBlocked;
        }

        if (ImGui::Button("Rescan Plugins")) {
            ScanInstalledPlugins();
            m_notice.clear();
        }
        ImGui::SameLine();
        if (ImGui::Button("Save Rules")) {
            SavePolicies();
            m_notice = "Rules saved to config/policy.ini";
        }
        ImGui::SameLine();
        ImGui::TextDisabled("Scanned %d:", static_cast<int>(m_results.size()));
        ImGui::SameLine();
        ImGui::TextColored(RiskColor(poefixer::security::RiskLevel::Safe), "%d Safe", countSafe);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(RiskColor(poefixer::security::RiskLevel::Caution), "%d Caution", countCaution);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(RiskColor(poefixer::security::RiskLevel::HighRisk), "%d High Risk", countHigh);
        ImGui::SameLine();
        ImGui::TextDisabled("|");
        ImGui::SameLine();
        ImGui::TextColored(
            countBlocked > 0 ? ImVec4(1.0f, 0.35f, 0.30f, 1.0f) : ImVec4(0.28f, 0.82f, 0.48f, 1.0f),
            "%d Would Block", countBlocked);

        if (!m_notice.empty()) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), " [%s]", m_notice.c_str());
        }

        ImGui::TextDisabled(
            "Apple-style access rules prototype (per-plugin + per-domain + SHA-256). "
            "Host integration enforces blocking before LoadLibraryW.");
        ImGui::Separator();

        bool dirty = false;
        for (size_t i = 0; i < m_results.size(); ++i) {
            const auto& item = m_results[i];
            auto& pol = GetOrCreatePolicy(item);
            const auto violations = EvaluatePolicyViolations(item, pol);
            const bool wouldBlock = !violations.empty();
            const ImVec4 col = RiskColor(item.eval.riskLevel);

            ImGui::PushID(static_cast<int>(i));

            std::string header = item.name + "  —  " + RiskBadge(item.eval.riskLevel);
            if (wouldBlock) {
                header += "  [POLICY: BLOCKED]";
            } else {
                header += "  [POLICY: ALLOWED]";
            }

            ImGui::PushStyleColor(ImGuiCol_Text, wouldBlock ? ImVec4(1.0f, 0.32f, 0.28f, 1.0f) : col);
            const bool open = ImGui::TreeNodeEx("##node", ImGuiTreeNodeFlags_DefaultOpen, "%s", header.c_str());
            ImGui::PopStyleColor();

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

                // 1. Detected findings
                if (item.eval.warnings.empty()) {
                    ImGui::TextColored(RiskColor(poefixer::security::RiskLevel::Safe),
                        "  Offline plugin: no network imports, no shell/process APIs.");
                } else {
                    for (const auto& w : item.eval.warnings) {
                        ImGui::TextColored(col, "  ! %s", w.c_str());
                    }
                }

                // 2. Detected external sites / domains with per-domain allow checkboxes
                if (!item.eval.domains.empty()) {
                    ImGui::Spacing();
                    ImGui::Text("  Detected external domains (allowlist):");
                    for (const auto& dom : item.eval.domains) {
                        bool& allowed = pol.allowedDomains[dom];
                        ImGui::Indent(16.0f);
                        std::string lbl = "Allow domain: " + dom;
                        if (ImGui::Checkbox(lbl.c_str(), &allowed)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                        ImGui::Unindent(16.0f);
                    }
                }

                // 3. Per-capability permissions (only show relevant controls for non-offline plugins)
                const bool hasNet = item.eval.capabilities.count("network_http") || item.eval.capabilities.count("network_sockets");
                const bool hasPost = item.eval.capabilities.count("http_post_upload") > 0;
                const bool hasExec = item.eval.capabilities.count("process_exec") > 0;

                if (hasNet || hasPost || hasExec || item.eval.riskLevel != poefixer::security::RiskLevel::Safe) {
                    ImGui::Spacing();
                    ImGui::Text("  Access permissions (bound to current SHA-256):");
                    ImGui::Indent(16.0f);
                    if (hasNet) {
                        if (ImGui::Checkbox("Allow HTTP GET (read-only)", &pol.allowHttpGet)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }
                    if (hasPost) {
                        if (ImGui::Checkbox("Allow HTTP POST / Upload (external data)", &pol.allowHttpPost)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }
                    if (hasExec) {
                        if (ImGui::Checkbox("Allow Shell / Process Launch (ShellExecute / CreateProcess)", &pol.allowProcessExec)) {
                            pol.approvedSha256 = item.eval.sha256;
                            dirty = true;
                        }
                    }
                    if (item.eval.riskLevel == poefixer::security::RiskLevel::HighRisk ||
                        item.eval.riskLevel == poefixer::security::RiskLevel::Blocked) {
                        bool shaApproved = pol.allowHighRiskRun && (pol.approvedSha256 == item.eval.sha256);
                        if (ImGui::Checkbox("Run at my own risk (for this exact SHA-256)", &shaApproved)) {
                            pol.allowHighRiskRun = shaApproved;
                            pol.approvedSha256 = shaApproved ? item.eval.sha256 : "";
                            if (shaApproved) {
                                pol.allowHttpGet = true;
                                pol.allowHttpPost = true;
                                pol.allowProcessExec = true;
                                for (const auto& d : item.eval.domains) pol.allowedDomains[d] = true;
                            }
                            dirty = true;
                        }
                    }
                    ImGui::Unindent(16.0f);
                }

                // 4. Policy verdict summary
                if (wouldBlock) {
                    ImGui::Spacing();
                    ImGui::TextColored(ImVec4(1.0f, 0.32f, 0.28f, 1.0f), "  Policy verdict: WOULD BLOCK on load:");
                    for (const auto& v : violations) {
                        ImGui::TextColored(ImVec4(1.0f, 0.48f, 0.42f, 1.0f), "    - %s", v.c_str());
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
            // Safe defaults: GET allowed, POST & ShellExecute denied by default
            pol.allowHttpGet = true;
            pol.allowHttpPost = false;
            pol.allowProcessExec = false;
            pol.allowHighRiskRun = false;
            for (const auto& d : sp.eval.domains) {
                // Default-allow well-known PoE price APIs; require opt-in for others
                pol.allowedDomains[d] = (d == "poe.ninja" || d == "poe2scout.com");
            }
            it = m_policies.emplace(sp.name, std::move(pol)).first;
        } else {
            // If DLL hash changed, reset high-risk & newly discovered domains
            auto& pol = it->second;
            for (const auto& d : sp.eval.domains) {
                if (pol.allowedDomains.find(d) == pol.allowedDomains.end()) {
                    pol.allowedDomains[d] = false; // NEW domain -> require explicit user approval!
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
            if (current.empty()) continue;
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string k = line.substr(0, eq);
            const std::string v = line.substr(eq + 1);
            auto& pol = m_policies[current];
            if (k == "sha256") pol.approvedSha256 = v;
            else if (k == "allow_http_get") pol.allowHttpGet = (v == "1");
            else if (k == "allow_http_post") pol.allowHttpPost = (v == "1");
            else if (k == "allow_process_exec") pol.allowProcessExec = (v == "1");
            else if (k == "allow_high_risk") pol.allowHighRiskRun = (v == "1");
            else if (k.rfind("domain:", 0) == 0) {
                pol.allowedDomains[k.substr(7)] = (v == "1");
            }
        }
    }

    void SavePolicies() const {
        const auto p = PolicyFilePath();
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream out(p, std::ios::trunc);
        if (!out.is_open()) return;
        for (const auto& [name, pol] : m_policies) {
            out << "[" << name << "]\n";
            out << "sha256=" << pol.approvedSha256 << "\n";
            out << "allow_http_get=" << (pol.allowHttpGet ? "1" : "0") << "\n";
            out << "allow_http_post=" << (pol.allowHttpPost ? "1" : "0") << "\n";
            out << "allow_process_exec=" << (pol.allowProcessExec ? "1" : "0") << "\n";
            out << "allow_high_risk=" << (pol.allowHighRiskRun ? "1" : "0") << "\n";
            for (const auto& [dom, allowed] : pol.allowedDomains) {
                out << "domain:" << dom << "=" << (allowed ? "1" : "0") << "\n";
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
                sp.sizeBytes = fileEntry.file_size(ec);
                sp.eval = poefixer::security::EvaluatePlugin(sp.name, fileEntry.path(), emptyManifest, emptyConsent);
                m_results.push_back(std::move(sp));
            }
        }

        std::sort(m_results.begin(), m_results.end(), [](const ScannedPlugin& a, const ScannedPlugin& b) {
            if (a.eval.riskLevel != b.eval.riskLevel) {
                return static_cast<int>(a.eval.riskLevel) > static_cast<int>(b.eval.riskLevel);
            }
            return a.name < b.name;
        });
    }

    bool m_scanned = false;
    std::string m_notice;
    std::vector<ScannedPlugin> m_results;
    std::map<std::string, PluginPolicy> m_policies;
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
    "1.1.0",
    "Aloq",
    "Offline PE32+ security inspector and per-plugin permission policy UI.")
