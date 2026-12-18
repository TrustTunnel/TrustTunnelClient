#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace ag::trusttunnel_linux {

/// Upper bound for a caller-supplied configuration, in bytes
inline constexpr size_t TT_MAX_CONFIG_BYTES = 4U * 1024U * 1024U;

/**
 * Check the configuration against the size limit before it is parsed.
 *
 * Parsing happens on the single-threaded event loop, so an oversized document would block the
 * daemon; rejecting it early keeps the loop responsive. The check itself is allocation-free.
 */
bool daemon_config_within_limit(std::string_view toml_config);

/**
 * Strip privileged fields from a client-supplied configuration and validate the TUN device name.
 *
 * `[listener.tun].netns` lets an unprivileged caller direct the daemon's network setup at an
 * arbitrary network namespace, and `use_existing` makes it operate on an arbitrary existing
 * interface, so both are neutralized. A non-empty `[listener.tun].device_name` is checked against
 * a strict allowlist and rejected on mismatch. Root-level file paths (`ssl_session_cache_path`,
 * `log_file_path`) are removed because the root daemon writes through them. Documents that do not
 * parse, or that carry an invalid `device_name`, yield `std::nullopt` so the caller can reject them
 * explicitly.
 */
std::optional<std::string> sanitize_daemon_config(std::string_view toml_config);

} // namespace ag::trusttunnel_linux
