use crate::settings::{Endpoint, Settings, SocksListener, TunListener};
use once_cell::sync::Lazy;
use std::iter::Iterator;

#[cfg(target_family = "unix")]
const OS_LINE_ENDING: &str = "\n";
#[cfg(target_family = "windows")]
const OS_LINE_ENDING: &str = "\r\n";

pub trait ToTomlComment {
    fn to_toml_comment(&self) -> String;
}

impl ToTomlComment for &str {
    fn to_toml_comment(&self) -> String {
        self.lines()
            .map(|x| format!("# {x}"))
            .collect::<Vec<_>>()
            .join(OS_LINE_ENDING)
    }
}

impl ToTomlComment for String {
    fn to_toml_comment(&self) -> String {
        self.as_str().to_toml_comment()
    }
}

pub static MAIN_TABLE: Lazy<String> = Lazy::new(|| {
    format!(
        r#"{}
loglevel = "{}"

{}
vpn_mode = "{}"

{}
killswitch_enabled = {}

{}
killswitch_allow_ports = []

{}
post_quantum_group_enabled = {}

{}
# exclusions_tcp_early_ack_enabled = {}

{}
# exclusions_preresolve_enabled = {}

{}
# exclusions_preresolve_max_queries = {}

{}
# exclusions_scannable_ports = "{}"

{}
exclusions = []
"#,
        Settings::doc_loglevel().to_toml_comment(),
        Settings::default_loglevel(),
        Settings::doc_vpn_mode().to_toml_comment(),
        Settings::default_vpn_mode(),
        Settings::doc_killswitch_enabled().to_toml_comment(),
        Settings::default_killswitch_enabled(),
        Settings::doc_killswitch_allow_ports().to_toml_comment(),
        Settings::doc_post_quantum_group_enabled().to_toml_comment(),
        Settings::default_post_quantum_group_enabled(),
        Settings::doc_exclusions_tcp_early_ack_enabled().to_toml_comment(),
        Settings::default_exclusions_tcp_early_ack_enabled(),
        Settings::doc_exclusions_preresolve_enabled().to_toml_comment(),
        Settings::default_exclusions_preresolve_enabled(),
        Settings::doc_exclusions_preresolve_max_queries().to_toml_comment(),
        Settings::default_exclusions_preresolve_max_queries(),
        Settings::doc_exclusions_scannable_ports().to_toml_comment(),
        Settings::default_exclusions_scannable_ports(),
        Settings::doc_exclusions().to_toml_comment(),
    )
});

pub static ENDPOINT: Lazy<String> = Lazy::new(|| {
    format!(
        r#"{}
[endpoint]
{}
hostname = ""
{}
addresses = []
{}
custom_sni = ""
{}
has_ipv6 = {}
{}
username = ""
{}
password = ""
{}
client_random = ""
{}
client_random_auth_key = ""
{}
skip_verification = false
{}
certificate = ""
{}
upstream_protocol = "{}"
{}
tls_profile = "{}"
{}
anti_dpi = false
{}
name = ""
{}
dns_upstreams = []

{}
[endpoint.subscription]
url = ""
"#,
        Endpoint::doc().to_toml_comment(),
        Endpoint::doc_hostname().to_toml_comment(),
        Endpoint::doc_addresses().to_toml_comment(),
        Endpoint::doc_custom_sni().to_toml_comment(),
        Endpoint::doc_has_ipv6().to_toml_comment(),
        Endpoint::default_has_ipv6(),
        Endpoint::doc_username().to_toml_comment(),
        Endpoint::doc_password().to_toml_comment(),
        Endpoint::doc_client_random().to_toml_comment(),
        Endpoint::doc_client_random_auth_key().to_toml_comment(),
        Endpoint::doc_skip_verification().to_toml_comment(),
        Endpoint::doc_certificate().to_toml_comment(),
        Endpoint::doc_upstream_protocol().to_toml_comment(),
        Endpoint::default_upstream_protocol(),
        Endpoint::doc_tls_profile().to_toml_comment(),
        Endpoint::default_tls_profile(),
        Endpoint::doc_anti_dpi().to_toml_comment(),
        Endpoint::doc_name().to_toml_comment(),
        Endpoint::doc_dns_upstreams().to_toml_comment(),
        Endpoint::doc_subscription().to_toml_comment(),
    )
});

pub const COMMON_LISTENER_TABLE: &str = r#"
# Defines the way to listen to network traffic by the kind of the nested table.
# Possible types:
#   * socks: SOCKS5 proxy with UDP support,
#   * tun: TUN device.
[listener]
"#;

pub static SOCKS_LISTENER: Lazy<String> = Lazy::new(|| {
    format!(
        r#"[listener.socks]
{}
address = "{}"
{}
username = ""
{}
password = ""
"#,
        SocksListener::doc_address().to_toml_comment(),
        SocksListener::default_address(),
        SocksListener::doc_username().to_toml_comment(),
        SocksListener::doc_password().to_toml_comment(),
    )
});

pub static TUN_LISTENER: Lazy<String> = Lazy::new(|| {
    format!(
        r#"[listener.tun]
{}
bound_if = "{}"
{}
included_routes = [{}]
{}
excluded_routes = [{}]
{}
mtu_size = {}
{}
# tcp_recv_buf_size = 0
{}
# tcp_send_buf_size = 0
{}
change_system_dns = {}
{}
device_name = "{}"
{}
use_existing = {}
"#,
        TunListener::doc_bound_if().to_toml_comment(),
        TunListener::default_bound_if(),
        TunListener::doc_included_routes().to_toml_comment(),
        TunListener::default_included_routes()
            .iter()
            .map(|x| format!("\"{x}\","))
            .collect::<Vec<_>>()
            .join(OS_LINE_ENDING),
        TunListener::doc_excluded_routes().to_toml_comment(),
        TunListener::default_excluded_routes()
            .iter()
            .map(|x| format!("\"{x}\","))
            .collect::<Vec<_>>()
            .join(OS_LINE_ENDING),
        TunListener::doc_mtu_size().to_toml_comment(),
        TunListener::default_mtu_size(),
        TunListener::doc_tcp_recv_buf_size().to_toml_comment(),
        TunListener::doc_tcp_send_buf_size().to_toml_comment(),
        TunListener::doc_change_system_dns().to_toml_comment(),
        TunListener::default_change_system_dns(),
        TunListener::doc_device_name().to_toml_comment(),
        TunListener::default_device_name(),
        TunListener::doc_use_existing().to_toml_comment(),
        TunListener::default_use_existing(),
    )
});
