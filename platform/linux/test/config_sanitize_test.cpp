#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <string_view>

#include <toml++/toml.h>

#include "daemon/config_sanitize.h"

using namespace ag::trusttunnel_linux;

TEST(DaemonConfigSanitizeTest, StripsNetnsAndResetsUseExisting) {
    constexpr std::string_view config = R"(
vpn_mode = "general"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.tun]
use_existing = true
device_name = "eth0"
netns = "netns0"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());

    toml::parse_result parsed = toml::parse(*sanitized);
    ASSERT_TRUE(static_cast<bool>(parsed));

    const toml::table &table = parsed.table();
    const toml::table *listener = table.get("listener") != nullptr ? table.get("listener")->as_table() : nullptr;
    ASSERT_NE(listener, nullptr);
    const toml::table *tun = listener->get("tun") != nullptr ? listener->get("tun")->as_table() : nullptr;
    ASSERT_NE(tun, nullptr);

    EXPECT_FALSE(tun->contains("netns"));
    ASSERT_TRUE(tun->contains("use_existing"));
    EXPECT_FALSE(tun->get("use_existing")->as_boolean()->get());
    // Harmless fields survive
    ASSERT_TRUE(tun->contains("device_name"));
    EXPECT_EQ(tun->get("device_name")->as_string()->get(), "eth0");
}

TEST(DaemonConfigSanitizeTest, KeepsHarmlessFields) {
    constexpr std::string_view config = R"(
vpn_mode = "general"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.tun]
included_routes = ["0.0.0.0/0"]
excluded_routes = ["10.0.0.0/8"]
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());
    EXPECT_EQ(*sanitized, config);
}

TEST(DaemonConfigSanitizeTest, NonBooleanUseExistingIsNotStripped) {
    // A non-boolean value cannot enable the privileged mode; the sanitizer leaves it alone and the
    // configuration parser rejects the document downstream.
    constexpr std::string_view config = R"(
vpn_mode = "general"

[listener.tun]
use_existing = "yes"
netns = "netns0"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());

    toml::parse_result parsed = toml::parse(*sanitized);
    ASSERT_TRUE(static_cast<bool>(parsed));
    const toml::table *tun = parsed.table().get("listener")->as_table()->get("tun")->as_table();
    EXPECT_FALSE(tun->contains("netns"));
    ASSERT_TRUE(tun->contains("use_existing"));
    EXPECT_EQ(tun->get("use_existing")->as_string()->get(), "yes");
}

TEST(DaemonConfigSanitizeTest, InvalidTomlIsRejected) {
    EXPECT_FALSE(sanitize_daemon_config("this is [[ not toml").has_value());
}

TEST(DaemonConfigSanitizeTest, StripsSessionCachePathWithoutTunListener) {
    // Root-level paths must be stripped even when [listener.tun] is absent
    constexpr std::string_view config = R"(
vpn_mode = "general"
ssl_session_cache_path = "/tmp/attacker-controlled"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.socks]
address = "127.0.0.1:0"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());

    toml::parse_result parsed = toml::parse(*sanitized);
    ASSERT_TRUE(static_cast<bool>(parsed));
    const toml::table &table = parsed.table();
    EXPECT_FALSE(table.contains("ssl_session_cache_path"));
    EXPECT_EQ(table.get("vpn_mode")->as_string()->get(), "general");
    EXPECT_NE(table.get("listener")->as_table()->get("socks"), nullptr);
}

TEST(DaemonConfigSanitizeTest, StripsLogFilePathAndKeepsOthers) {
    constexpr std::string_view config = R"(
vpn_mode = "general"
ssl_session_cache_path = "/tmp/cache"
log_file_path = "/tmp/log"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());

    toml::parse_result parsed = toml::parse(*sanitized);
    ASSERT_TRUE(static_cast<bool>(parsed));
    const toml::table &table = parsed.table();
    EXPECT_FALSE(table.contains("ssl_session_cache_path"));
    EXPECT_FALSE(table.contains("log_file_path"));
    EXPECT_EQ(table.get("vpn_mode")->as_string()->get(), "general");
    EXPECT_NE(table.get("endpoint"), nullptr);
}

TEST(DaemonConfigLimitTest, AcceptsConfigurationsUpToTheLimit) {
    EXPECT_TRUE(daemon_config_within_limit(""));
    EXPECT_TRUE(daemon_config_within_limit(std::string(TT_MAX_CONFIG_BYTES, 'a')));
    EXPECT_FALSE(daemon_config_within_limit(std::string(TT_MAX_CONFIG_BYTES + 1, 'a')));
}

TEST(DaemonConfigSanitizeTest, DocumentWithoutTunListenerIsReturnedVerbatim) {
    constexpr std::string_view config = R"(
# a comment that must survive
vpn_mode = "general"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.socks]
address = "127.0.0.1:0"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());
    EXPECT_EQ(*sanitized, config);
}

TEST(DaemonConfigSanitizeTest, AcceptsValidDeviceName) {
    constexpr std::string_view config = R"(
vpn_mode = "general"

[endpoint]
hostname = "vpn.example.com"
addresses = ["127.0.0.1:443"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.tun]
device_name = "tt-vpn_1.0"
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());
    EXPECT_EQ(*sanitized, config);
}

TEST(DaemonConfigSanitizeTest, KeepsEmptyDeviceName) {
    constexpr std::string_view config = R"(
vpn_mode = "general"

[listener.tun]
device_name = ""
)";
    std::optional<std::string> sanitized = sanitize_daemon_config(config);
    ASSERT_TRUE(sanitized.has_value());
    EXPECT_EQ(*sanitized, config);
}

TEST(DaemonConfigSanitizeTest, RejectsInvalidDeviceName) {
    const std::string invalid_names[] = {
            "x;id",
            "a${IFS}b",
            "-foo",
            ".foo",
            "tun/0",
            "eth 0",
            "abcdefghijklmnop",
    };
    for (const auto &name : invalid_names) {
        const std::string config = "[listener.tun]\ndevice_name = \"" + name + "\"\n";
        EXPECT_FALSE(sanitize_daemon_config(config).has_value()) << "device_name: " << name;
    }
    EXPECT_FALSE(sanitize_daemon_config("[listener.tun]\ndevice_name = 123\n").has_value());
    EXPECT_FALSE(sanitize_daemon_config("[listener.tun]\ndevice_name = [\"tun0\"]\n").has_value());
}
