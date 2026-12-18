#include "daemon/config_sanitize.h"

#include <sstream>
#include <string_view>
#include <utility>

#include <toml++/toml.h>

#include "common/logger.h"

namespace ag::trusttunnel_linux {

static const Logger g_sanitize_logger("TRUSTTUNNELD");

// The kernel rejects interface names longer than IFNAMSIZ - 1 (15) characters, and the daemon
// builds shell commands from the name, so keep it to a strict alphanumeric allowlist. The first
// character may not be '-' or '.', which would let the name be parsed as an option.
static bool is_valid_device_name(std::string_view name) {
    if (name.empty() || name.size() > 15) {
        return false;
    }
    auto is_name_char = [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    };
    if (!is_name_char(name.front()) && name.front() != '_') {
        return false;
    }
    for (size_t i = 1; i < name.size(); ++i) {
        if (!is_name_char(name[i]) && name[i] != '_' && name[i] != '.' && name[i] != '-') {
            return false;
        }
    }
    return true;
}

bool daemon_config_within_limit(std::string_view toml_config) {
    return toml_config.size() <= TT_MAX_CONFIG_BYTES;
}

std::optional<std::string> sanitize_daemon_config(std::string_view toml_config) {
    toml::parse_result parsed = toml::parse(toml_config);
    if (!parsed) {
        // The caller rejects the request; do not fall back to the raw document
        return std::nullopt;
    }

    toml::table &table = parsed.table();
    bool changed = false;

    // Root-level file paths are stripped first, so a document without [listener.tun] is sanitized
    // too. Any removal rebuilds the document through toml_formatter below: comments and original
    // formatting are lost, the semantics are preserved.
    if (table.contains("ssl_session_cache_path")) {
        warnlog(g_sanitize_logger, "Stripping privileged config parameter ssl_session_cache_path");
        table.erase("ssl_session_cache_path");
        changed = true;
    }
    if (table.contains("log_file_path")) {
        // Defence in depth: the key is declared but not read from TOML yet, so this is not a live
        // hole today; strip it so enabling the option later cannot reopen one
        warnlog(g_sanitize_logger, "Stripping privileged config parameter log_file_path");
        table.erase("log_file_path");
        changed = true;
    }

    auto *listener = table.get("listener");
    auto *listener_table = listener != nullptr ? listener->as_table() : nullptr;
    auto *tun = listener_table != nullptr && listener_table->contains("tun") ? listener_table->get("tun")->as_table()
                                                                             : nullptr;
    if (tun == nullptr) {
        // Nothing else to strip: keep the original document, including comments and formatting
        if (!changed) {
            return std::string(toml_config);
        }
    } else {
        if (tun->contains("netns")) {
            warnlog(g_sanitize_logger, "Stripping privileged config parameter listener.tun.netns");
            tun->erase("netns");
            changed = true;
        }
        if (auto *use_existing = tun->get("use_existing");
                use_existing != nullptr && use_existing->is_boolean() && use_existing->as_boolean()->get()) {
            warnlog(g_sanitize_logger, "Resetting privileged config parameter listener.tun.use_existing to false");
            tun->insert_or_assign("use_existing", false);
            changed = true;
        }
        if (auto *device_name = tun->get("device_name")) {
            const auto *name = device_name->as_string();
            if (name == nullptr || (!name->get().empty() && !is_valid_device_name(name->get()))) {
                warnlog(g_sanitize_logger, "Rejecting invalid config parameter listener.tun.device_name");
                return std::nullopt;
            }
        }
    }

    if (!changed) {
        return std::string(toml_config);
    }

    std::ostringstream output;
    output << toml::toml_formatter{table};
    return output.str();
}

} // namespace ag::trusttunnel_linux
