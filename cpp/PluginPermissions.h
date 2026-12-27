#pragma once
// POEFixer SDK Permission Model (Apple-style per-plugin capabilities).
//
// Designed to layer cleanly on top of POEFixer Plugin ABI v6 (append-only):
//   1. Each plugin declares the permissions it needs (e.g. GameMap, Inventory, HttpGet).
//   2. Host shows a consent prompt on first load or whenever a plugin update
//      requests NEW permissions (bound to the DLL's SHA-256).
//   3. Host hands the plugin a per-plugin filtered copy of HostAbi where any
//      ungranted service vtable is zeroed out (nullptr).
//   4. Optional append-only HttpServiceAbi lets plugins make HTTP requests
//      through the host (enforcing GET vs POST and domain allowlists), while
//      PluginSecurityGuard.h flags any DLL that bypasses it via raw WinHTTP/WinSock.

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace poefixer::security {

enum PermissionBits : uint64_t {
    PERM_NONE             = 0,
    PERM_GAME_SNAPSHOT    = 1ull << 0,  // GameService, TerrainService, AtlasService, RuneshapeService, SekhemaService
    PERM_ENTITIES         = 1ull << 1,  // EntitiesService, ComponentsService
    PERM_INVENTORY        = 1ull << 2,  // InventoryService (stash, guild stash, merchant tabs, items)
    PERM_UI_AND_OVERLAY   = 1ull << 3,  // UiService, RenderService, OverlayService
    PERM_FLASKS           = 1ull << 4,  // FlasksService
    PERM_PRICES           = 1ull << 5,  // PricesService
    PERM_RAW_MEMORY       = 1ull << 6,  // MemoryService (direct game process memory reads)
    PERM_HTTP_GET         = 1ull << 7,  // Host HttpServiceAbi GET (read-only, domain-restricted)
    PERM_HTTP_POST        = 1ull << 8,  // Host HttpServiceAbi POST/PUT (outbound data — blocked by default)
    PERM_INPUT_AUTOMATION = 1ull << 9,  // Synthetic mouse/keyboard input (SendInput — pick up / drop / click items)
};

// Proposed append-only tail extension for HostAbi (no SDK v6 breaking change):
//
//   typedef enum {
//       PSDK_HTTP_GET  = 0,
//       PSDK_HTTP_POST = 1,
//   } PsdkHttpMethod;
//
//   typedef struct {
//       int32_t (*request)(
//           PsdkHttpMethod method,
//           const char* url,
//           const char* body_utf8,      // NULL for GET
//           char* out_buf,
//           size_t out_buf_size,
//           int32_t* out_http_status);  // returns 1 on success, 0 on error/denied
//   } HttpServiceAbi;
//
// Inside host's HttpServiceAbi::request():
//   - Check if this plugin has PERM_HTTP_GET (or PERM_HTTP_POST for POST).
//   - Check if URL host is in the user-approved domain allowlist (e.g. "poe.ninja").
//   - Deny immediately if revoked by the user in Plugin Manager settings.

struct DomainRule {
    bool allowGet  = true;
    bool allowPost = false; // POST/PUT denied per-domain by default
};

struct PermissionGrant {
    std::string sha256;
    uint64_t grantedMask = PERM_NONE;
    std::map<std::string, DomainRule> domainRules; // domain -> {allowGet, allowPost}
};

struct PermissionDiff {
    bool needsPrompt = false;
    uint64_t newlyRequestedMask = PERM_NONE;
    std::vector<std::string> newlyRequestedGetDomains;
    std::vector<std::string> newlyRequestedPostDomains;
};

inline std::vector<std::string> DescribePermissions(uint64_t mask) {
    std::vector<std::string> out;
    if (mask & PERM_GAME_SNAPSHOT)  out.push_back("Read game state, map & terrain");
    if (mask & PERM_ENTITIES)       out.push_back("Read nearby entities & components");
    if (mask & PERM_INVENTORY)      out.push_back("Access inventory, stash & items");
    if (mask & PERM_UI_AND_OVERLAY) out.push_back("Read UI state & draw overlay");
    if (mask & PERM_FLASKS)         out.push_back("Read flask state");
    if (mask & PERM_PRICES)         out.push_back("Read host price database");
    if (mask & PERM_RAW_MEMORY)     out.push_back("Direct game memory read (MemoryService)");
    if (mask & PERM_HTTP_GET)       out.push_back("Send external HTTP GET requests (read-only)");
    if (mask & PERM_HTTP_POST)        out.push_back("Send external HTTP POST requests (can upload data!)");
    if (mask & PERM_INPUT_AUTOMATION) out.push_back("Simulate mouse clicks & keyboard input (SendInput)");
    return out;
}

class PermissionStore {
public:
    bool HasGrant(const std::string& pluginId) const {
        return m_grants.count(pluginId) > 0;
    }

    PermissionDiff CheckRequest(
        const std::string& pluginId,
        const std::string& dllSha256,
        uint64_t requestedMask,
        const std::map<std::string, DomainRule>& requestedDomains) const
    {
        PermissionDiff diff;
        auto it = m_grants.find(pluginId);
        if (it == m_grants.end()) {
            diff.needsPrompt = (requestedMask != PERM_NONE) || !requestedDomains.empty();
            diff.newlyRequestedMask = requestedMask;
            for (const auto& [d, rule] : requestedDomains) {
                if (rule.allowGet)  diff.newlyRequestedGetDomains.push_back(d);
                if (rule.allowPost) diff.newlyRequestedPostDomains.push_back(d);
            }
            return diff;
        }

        const auto& g = it->second;
        diff.newlyRequestedMask = requestedMask & ~g.grantedMask;
        for (const auto& [d, req] : requestedDomains) {
            auto git = g.domainRules.find(d);
            const bool hadGet  = (git != g.domainRules.end()) && git->second.allowGet;
            const bool hadPost = (git != g.domainRules.end()) && git->second.allowPost;
            if (req.allowGet  && !hadGet)  diff.newlyRequestedGetDomains.push_back(d);
            if (req.allowPost && !hadPost) diff.newlyRequestedPostDomains.push_back(d);
        }

        const bool hashChangedWithSensitivePerms =
            (g.sha256 != dllSha256) &&
            ((requestedMask & (PERM_HTTP_POST | PERM_RAW_MEMORY | PERM_INVENTORY)) != 0);

        diff.needsPrompt =
            (diff.newlyRequestedMask != PERM_NONE) ||
            !diff.newlyRequestedGetDomains.empty() ||
            !diff.newlyRequestedPostDomains.empty() ||
            hashChangedWithSensitivePerms;
        return diff;
    }

    void SaveGrant(
        const std::string& pluginId,
        const std::string& dllSha256,
        uint64_t grantedMask,
        const std::map<std::string, DomainRule>& domainRules)
    {
        m_grants[pluginId] = PermissionGrant{ dllSha256, grantedMask, domainRules };
    }

    uint64_t GetGrantedMask(const std::string& pluginId) const {
        auto it = m_grants.find(pluginId);
        return (it != m_grants.end()) ? it->second.grantedMask : PERM_NONE;
    }

    bool IsRequestAllowed(const std::string& pluginId, const std::string& domain, bool isPost) const {
        auto it = m_grants.find(pluginId);
        if (it == m_grants.end()) return false;
        auto dit = it->second.domainRules.find(domain);
        if (dit == it->second.domainRules.end()) return false;
        return isPost ? dit->second.allowPost : dit->second.allowGet;
    }

    // Example template for host-side HostAbi filtering:
    //
    //   HostAbi filtered = fullHostAbi;
    //   if (!(granted & PERM_INVENTORY))  std::memset(&filtered.inventory, 0, sizeof(filtered.inventory));
    //   if (!(granted & PERM_RAW_MEMORY)) std::memset(&filtered.memory,    0, sizeof(filtered.memory));
    //   if (!(granted & PERM_ENTITIES))   std::memset(&filtered.entities,  0, sizeof(filtered.entities));
    //   if (!(granted & PERM_FLASKS))     std::memset(&filtered.flasks,    0, sizeof(filtered.flasks));
    //   // Pass &filtered into PluginSDK_AttachHost() for this plugin instance.

private:
    std::map<std::string, PermissionGrant> m_grants;
};

} // namespace poefixer::security
