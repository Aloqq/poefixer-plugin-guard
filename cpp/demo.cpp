#include "PluginSecurityGuard.h"
#include "PluginPermissions.h"

#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: guard_demo.exe <path-to-plugin.dll> [pluginId]\n";
        return 1;
    }

    const std::filesystem::path dllPath = argv[1];
    const std::string pluginId = (argc >= 3) ? argv[2] : dllPath.stem().string();

    poefixer::security::ConsentStore consent;
    poefixer::security::ManifestVerdict manifest; // Empty = offline local PE fallback mode

    auto result = poefixer::security::EvaluatePlugin(pluginId, dllPath, manifest, consent);

    std::cout << "=== Pre-LoadLibrary Security Guard ===\n";
    std::cout << "Plugin:       " << pluginId << "\n";
    std::cout << "SHA-256:      " << result.sha256 << "\n";
    std::cout << "Risk Level:   " << poefixer::security::RiskLevelName(result.riskLevel) << "\n";
    std::cout << "Decision:     " << poefixer::security::DecisionName(result.decision) << "\n";
    std::cout << "VT Report:    " << result.vtReportUrl << "\n";
    std::cout << "Capabilities: ";
    if (result.capabilities.empty()) {
        std::cout << "none\n";
    } else {
        bool first = true;
        for (const auto& c : result.capabilities) {
            if (!first) std::cout << ", ";
            std::cout << c;
            first = false;
        }
        std::cout << "\n";
    }
    for (const auto& w : result.warnings) {
        std::cout << "  ! " << w << "\n";
    }

    // Demonstrate Apple-style per-site GET/POST permission diffing on first run vs. update
    poefixer::security::PermissionStore permStore;
    const uint64_t v1Perms = poefixer::security::PERM_GAME_SNAPSHOT
                           | poefixer::security::PERM_ENTITIES
                           | poefixer::security::PERM_UI_AND_OVERLAY
                           | poefixer::security::PERM_HTTP_GET;
    std::map<std::string, poefixer::security::DomainRule> v1Domains = {
        { "poe.ninja", { true, false } }
    };
    auto diff1 = permStore.CheckRequest(pluginId, result.sha256, v1Perms, v1Domains);
    std::cout << "\n=== SDK Permission Prompt (First Load) ===\n";
    std::cout << "Needs user prompt: " << (diff1.needsPrompt ? "YES" : "NO") << "\n";
    for (const auto& desc : poefixer::security::DescribePermissions(diff1.newlyRequestedMask)) {
        std::cout << "  + " << desc << "\n";
    }

    // User approves v1 permissions; simulate an update suddenly requesting HTTP POST on a new site
    permStore.SaveGrant(pluginId, result.sha256, v1Perms, v1Domains);
    std::map<std::string, poefixer::security::DomainRule> v2Domains = {
        { "poe.ninja", { true, false } },
        { "unknown-host.example", { true, true } }
    };
    auto diff2 = permStore.CheckRequest(pluginId, "0000_new_release_hash", v1Perms | poefixer::security::PERM_HTTP_POST, v2Domains);
    std::cout << "\n=== SDK Permission Prompt (Simulated Update Adding HTTP POST) ===\n";
    std::cout << "Needs user prompt: " << (diff2.needsPrompt ? "YES" : "NO") << "\n";
    for (const auto& desc : poefixer::security::DescribePermissions(diff2.newlyRequestedMask)) {
        std::cout << "  + NEW: " << desc << "\n";
    }
    for (const auto& dom : diff2.newlyRequestedGetDomains) {
        std::cout << "  + NEW GET site:  " << dom << "\n";
    }
    for (const auto& dom : diff2.newlyRequestedPostDomains) {
        std::cout << "  + NEW POST site: " << dom << "\n";
    }
    return 0;
}
