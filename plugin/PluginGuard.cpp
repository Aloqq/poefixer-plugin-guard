// PluginGuard.cpp — POEFixer (SDK v6) offline security inspector plugin.
// Scans all installed plugin DLLs in the POEFixer Plugins\ directory using
// static PE32+ analysis (imports, entropy, HTTP POST/PUT, webhooks, dangerous
// WinAPI calls, SHA-256) and displays a clear audit dashboard in Settings.
//
// PluginGuard itself makes ZERO network calls and imports ZERO shell/process
// APIs, so it always audits as 100% offline / SAFE.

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

#include <algorithm>
#include <filesystem>
#include <string>
#include <vector>

namespace {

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

const char* RiskBadgeRu(poefixer::security::RiskLevel lvl) {
    using poefixer::security::RiskLevel;
    switch (lvl) {
    case RiskLevel::Safe:     return "SAFE (Offline)";
    case RiskLevel::Caution:  return "CAUTION";
    case RiskLevel::HighRisk: return "HIGH RISK";
    case RiskLevel::Blocked:  return "BLOCKED";
    }
    return "UNKNOWN";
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
        m_scanned = false;
        ctx()->Log.Info("PluginGuard enabled");
    }

    void DrawSettings() override {
        if (ctx()->ImGuiContext) {
            ImGui::SetCurrentContext(static_cast<ImGuiContext*>(ctx()->ImGuiContext));
        }

        if (!m_scanned) {
            ScanInstalledPlugins();
        }

        int countSafe = 0, countCaution = 0, countHigh = 0;
        for (const auto& item : m_results) {
            using poefixer::security::RiskLevel;
            if (item.eval.riskLevel == RiskLevel::Safe) ++countSafe;
            else if (item.eval.riskLevel == RiskLevel::Caution) ++countCaution;
            else ++countHigh;
        }

        // Top summary & rescan button
        if (ImGui::Button("Rescan Plugins")) {
            ScanInstalledPlugins();
            m_copiedNotice.clear();
        }
        ImGui::SameLine();
        ImGui::TextDisabled("Scanned %d DLLs:", static_cast<int>(m_results.size()));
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

        if (!m_copiedNotice.empty()) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), "  [%s]", m_copiedNotice.c_str());
        }

        ImGui::TextDisabled("Offline PE32+ static audit (imports, entropy/packers, HTTP POST/PUT, webhooks, SHA-256).");
        ImGui::Separator();

        if (m_results.empty()) {
            ImGui::TextDisabled("No plugin DLLs found in: %s", m_pluginsRootUtf8.c_str());
            return;
        }

        for (size_t i = 0; i < m_results.size(); ++i) {
            const auto& item = m_results[i];
            const ImVec4 col = RiskColor(item.eval.riskLevel);

            ImGui::PushID(static_cast<int>(i));

            std::string header = item.name + "  —  " + RiskBadgeRu(item.eval.riskLevel);
            if (!item.eval.capabilities.empty()) {
                header += "  [";
                bool first = true;
                for (const auto& c : item.eval.capabilities) {
                    if (!first) header += ", ";
                    header += c;
                    first = false;
                }
                header += "]";
            }

            ImGui::PushStyleColor(ImGuiCol_Text, col);
            const bool open = ImGui::TreeNodeEx("##node", ImGuiTreeNodeFlags_DefaultOpen, "%s", header.c_str());
            ImGui::PopStyleColor();

            if (open) {
                const double kb = static_cast<double>(item.sizeBytes) / 1024.0;
                ImGui::TextDisabled("File: %s (%.1f KB)", item.relPath.c_str(), kb);
                ImGui::TextDisabled("SHA-256: %s", item.eval.sha256.c_str());

                if (ImGui::SmallButton("Copy SHA-256")) {
                    ImGui::SetClipboardText(item.eval.sha256.c_str());
                    m_copiedNotice = "Copied SHA-256 for " + item.name;
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Copy VirusTotal URL")) {
                    ImGui::SetClipboardText(item.eval.vtReportUrl.c_str());
                    m_copiedNotice = "Copied VT link for " + item.name;
                }

                if (item.eval.warnings.empty()) {
                    ImGui::TextColored(RiskColor(poefixer::security::RiskLevel::Safe),
                        "  No network imports, no dangerous WinAPI, normal section entropy.");
                } else {
                    for (const auto& w : item.eval.warnings) {
                        ImGui::TextColored(col, "  ! %s", w.c_str());
                    }
                }

                ImGui::Spacing();
                ImGui::TreePop();
            }

            ImGui::PopID();
        }
    }

private:
    void ScanInstalledPlugins() {
        m_results.clear();
        m_scanned = true;

        std::error_code ec;
        const std::filesystem::path pluginsRoot = DirectoryPath().parent_path();
        m_pluginsRootUtf8 = pluginsRoot.u8string().empty()
            ? pluginsRoot.string()
            : std::string(reinterpret_cast<const char*>(pluginsRoot.u8string().data()), pluginsRoot.u8string().size());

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

        // Sort highest risk first, then alphabetically
        std::sort(m_results.begin(), m_results.end(), [](const ScannedPlugin& a, const ScannedPlugin& b) {
            if (a.eval.riskLevel != b.eval.riskLevel) {
                return static_cast<int>(a.eval.riskLevel) > static_cast<int>(b.eval.riskLevel);
            }
            return a.name < b.name;
        });
    }

    bool m_scanned = false;
    std::string m_pluginsRootUtf8;
    std::string m_copiedNotice;
    std::vector<ScannedPlugin> m_results;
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
    "1.0.0",
    "Aloq",
    "Offline PE32+ security inspector for installed POEFixer plugin DLLs.")
