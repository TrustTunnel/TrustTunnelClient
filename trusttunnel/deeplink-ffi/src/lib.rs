use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use serde::{Deserialize, Serialize};
use trusttunnel_settings::{
    deeplink_config_from_endpoint, endpoint_from_deeplink_config, Endpoint,
};

#[derive(Deserialize, Serialize)]
struct EndpointWrapper {
    endpoint: Endpoint,
}

fn decode_to_endpoint_toml(uri: &str) -> Result<String, String> {
    let config = trusttunnel_deeplink::decode(uri).map_err(|e| e.to_string())?;
    let endpoint = endpoint_from_deeplink_config(config)?;
    let wrapper = EndpointWrapper { endpoint };
    toml::to_string(&wrapper).map_err(|e| e.to_string())
}

fn encode_endpoint_toml(endpoint_toml: &str) -> Result<String, String> {
    let wrapper: EndpointWrapper = toml::from_str(endpoint_toml).map_err(|e| e.to_string())?;
    let config = deeplink_config_from_endpoint(&wrapper.endpoint)?;
    trusttunnel_deeplink::encode(&config).map_err(|e| e.to_string())
}

/// Opaque error object. Free with `trusttunnel_deeplink_error_free`.
#[repr(C)]
pub struct DeepLinkError {
    message: *mut c_char,
}

impl DeepLinkError {
    fn new(msg: String) -> *mut Self {
        let message = CString::new(msg).unwrap_or_else(|_| CString::new("unknown error").unwrap());
        Box::into_raw(Box::new(DeepLinkError {
            message: message.into_raw(),
        }))
    }
}

/// Free an error returned by any `trusttunnel_deeplink_*` function.
/// Passing NULL is safe.
///
/// # Safety
/// `error` must be NULL or a pointer returned by a `trusttunnel_deeplink_*`
/// function. The pointer must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_deeplink_error_free(error: *mut DeepLinkError) {
    if !error.is_null() {
        unsafe {
            let e = Box::from_raw(error);
            drop(CString::from_raw(e.message));
        }
    }
}

/// Return the NULL-terminated error message. The pointer is valid until
/// `trusttunnel_deeplink_error_free` is called on `error`.
#[no_mangle]
pub extern "C" fn trusttunnel_deeplink_error_message(error: &DeepLinkError) -> *const c_char {
    error.message
}

/// Decode a `tt://` URI into a NULL-terminated `[endpoint]` TOML string.
///
/// On success, returns a heap-allocated string the caller MUST free with
/// `trusttunnel_deeplink_string_free`.
/// On failure, returns NULL and writes a heap-allocated `DeepLinkError`
/// into `*error` (if `error` is non-NULL). Free it with
/// `trusttunnel_deeplink_error_free`.
///
/// # Safety
/// `uri` must be NULL or a valid NUL-terminated C string. `error` must be NULL
/// or point to a writable `*mut DeepLinkError` slot.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_deeplink_decode(
    uri: *const c_char,
    error: *mut *mut DeepLinkError,
) -> *mut c_char {
    let write_error = |msg: String| {
        if !error.is_null() {
            unsafe { *error = DeepLinkError::new(msg) };
        }
    };

    if uri.is_null() {
        write_error("URI pointer is null".to_string());
        return std::ptr::null_mut();
    }

    let uri_str = unsafe {
        match CStr::from_ptr(uri).to_str() {
            Ok(s) => s,
            Err(e) => {
                write_error(format!("Invalid UTF-8 in URI: {}", e));
                return std::ptr::null_mut();
            }
        }
    };

    match decode_to_endpoint_toml(uri_str) {
        Ok(toml_str) => match CString::new(toml_str) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                write_error(format!("TOML output contains null byte: {}", e));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            write_error(e);
            std::ptr::null_mut()
        }
    }
}

/// Encode an `[endpoint]` TOML section into a NULL-terminated `tt://` URI.
///
/// The input must use the same `[endpoint]` TOML layout that
/// `trusttunnel_deeplink_decode` produces.
///
/// On success, returns a heap-allocated string the caller MUST free with
/// `trusttunnel_deeplink_string_free`.
/// On failure, returns NULL and writes a heap-allocated `DeepLinkError`
/// into `*error` (if `error` is non-NULL). Free it with
/// `trusttunnel_deeplink_error_free`.
///
/// # Safety
/// `endpoint_toml` must be NULL or a valid NUL-terminated C string. `error`
/// must be NULL or point to a writable `*mut DeepLinkError` slot.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_deeplink_encode(
    endpoint_toml: *const c_char,
    error: *mut *mut DeepLinkError,
) -> *mut c_char {
    let write_error = |msg: String| {
        if !error.is_null() {
            unsafe { *error = DeepLinkError::new(msg) };
        }
    };

    if endpoint_toml.is_null() {
        write_error("Endpoint TOML pointer is null".to_string());
        return std::ptr::null_mut();
    }

    let endpoint_toml_str = unsafe {
        match CStr::from_ptr(endpoint_toml).to_str() {
            Ok(s) => s,
            Err(e) => {
                write_error(format!("Invalid UTF-8 in endpoint TOML: {}", e));
                return std::ptr::null_mut();
            }
        }
    };

    match encode_endpoint_toml(endpoint_toml_str) {
        Ok(uri) => match CString::new(uri) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                write_error(format!("URI output contains null byte: {}", e));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            write_error(e);
            std::ptr::null_mut()
        }
    }
}

/// Free a string returned by `trusttunnel_deeplink_decode` or
/// `trusttunnel_deeplink_encode`.
/// Passing NULL is safe.
///
/// # Safety
/// `ptr` must be NULL or a pointer returned by `trusttunnel_deeplink_decode`
/// or `trusttunnel_deeplink_encode`. The pointer must not be used after this
/// call.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_deeplink_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trusttunnel_deeplink::{DeepLinkConfig, Protocol, TlsProfile};

    fn decode(uri: *const c_char, error: *mut *mut DeepLinkError) -> *mut c_char {
        unsafe { trusttunnel_deeplink_decode(uri, error) }
    }

    fn encode(endpoint_toml: *const c_char, error: *mut *mut DeepLinkError) -> *mut c_char {
        unsafe { trusttunnel_deeplink_encode(endpoint_toml, error) }
    }

    fn string_free(ptr: *mut c_char) {
        unsafe { trusttunnel_deeplink_string_free(ptr) }
    }

    fn error_free(error: *mut DeepLinkError) {
        unsafe { trusttunnel_deeplink_error_free(error) }
    }

    #[test]
    fn test_decode_invalid_scheme() {
        let result = decode_to_endpoint_toml("http://example.com");
        assert!(result.is_err(), "Should reject non-tt:// URIs");
    }

    #[test]
    fn test_decode_empty_string() {
        let result = decode_to_endpoint_toml("");
        assert!(result.is_err(), "Should reject empty string");
    }

    #[test]
    fn test_decode_tt_scheme_empty_payload() {
        let result = decode_to_endpoint_toml("tt://");
        assert!(result.is_err(), "Should reject empty payload");
    }

    #[test]
    fn test_ffi_null_input() {
        let mut error: *mut DeepLinkError = std::ptr::null_mut();
        let ptr = decode(std::ptr::null(), &mut error);
        assert!(ptr.is_null(), "Should return NULL for null input");
        assert!(!error.is_null(), "Should set error for null input");
        error_free(error);
    }

    #[test]
    fn test_ffi_null_error_param() {
        let ptr = decode(std::ptr::null(), std::ptr::null_mut());
        assert!(
            ptr.is_null(),
            "Should return NULL for null input even without error param"
        );
    }

    #[test]
    fn test_ffi_free_does_not_panic_on_null() {
        string_free(std::ptr::null_mut());
        error_free(std::ptr::null_mut());
    }

    #[test]
    fn test_roundtrip() {
        let config = DeepLinkConfig {
            hostname: Some("vpn.example.com".to_string()),
            addresses: vec!["1.2.3.4:443".parse().unwrap()],
            username: Some("alice".to_string()),
            password: Some("s3cr3t".to_string()),
            client_random_prefix: Some("aabb".to_string()),
            client_random_auth_key: Some("aabbccdd".to_string()),
            tls_profile: Some(TlsProfile::Firefox),
            custom_sni: None,
            has_ipv6: true,
            skip_verification: false,
            certificate: None,
            upstream_protocol: Protocol::Http2,
            anti_dpi: false,
            dns_upstreams: vec!["tls://dns.adguard-dns.com".to_string()],
            name: Some("Example VPN".to_string()),
            subscription_url: None,
        };

        let uri = trusttunnel_deeplink::encode(&config).expect("encode should succeed");
        let toml_str = decode_to_endpoint_toml(&uri).expect("round-trip decode should succeed");

        assert!(
            toml_str.contains("[endpoint]"),
            "Output must contain [endpoint] header"
        );
        assert!(
            toml_str.contains("hostname"),
            "Output must contain hostname field"
        );
        assert!(
            toml_str.contains("vpn.example.com"),
            "Output must contain the hostname value"
        );
        assert!(toml_str.contains("alice"), "Output must contain username");
        assert!(
            toml_str.contains("client_random = \"aabb\""),
            "Output must contain client_random prefix field with value"
        );
        assert!(
            toml_str.contains("client_random_auth_key"),
            "Output must contain client_random_auth_key field"
        );
        assert!(
            toml_str.contains("aabbccdd"),
            "Output must contain the auth key value"
        );
        assert!(
            toml_str.contains("dns.adguard-dns.com"),
            "Output must contain dns_upstreams value"
        );
        assert!(
            toml_str.contains("Example VPN"),
            "Output must contain name value"
        );
        assert!(
            toml_str.contains("tls_profile = \"firefox\""),
            "Output must contain tls_profile value"
        );
    }

    #[test]
    fn test_encode_invalid_toml() {
        let result = encode_endpoint_toml("not a valid toml");
        assert!(result.is_err(), "Invalid TOML must be rejected");
    }

    #[test]
    fn test_encode_missing_endpoint_table() {
        let result = encode_endpoint_toml("hostname = \"vpn.example.com\"");
        assert!(result.is_err(), "Missing [endpoint] table must be rejected");
    }

    #[test]
    fn test_encode_roundtrip() {
        let endpoint = Endpoint {
            hostname: "vpn.example.com".to_string(),
            addresses: vec!["1.2.3.4:443".to_string()],
            has_ipv6: false,
            username: "alice".to_string(),
            password: "s3cr3t".to_string(),
            client_random: "aabb".to_string(),
            client_random_auth_key: "aabbccdd".to_string(),
            skip_verification: true,
            certificate: None,
            upstream_protocol: "http3".to_string(),
            tls_profile: "chrome".to_string(),
            anti_dpi: true,
            custom_sni: "sni.example.com".to_string(),
            dns_upstreams: vec!["tls://dns.adguard-dns.com".to_string()],
            name: Some("Example VPN".to_string()),
            subscription: None,
        };
        let endpoint_toml = toml::to_string(&EndpointWrapper { endpoint }).unwrap();

        let uri = encode_endpoint_toml(&endpoint_toml).expect("encode should succeed");
        let decoded = trusttunnel_deeplink::decode(&uri).expect("decode should succeed");

        assert_eq!(decoded.hostname.as_deref(), Some("vpn.example.com"));
        assert_eq!(decoded.username.as_deref(), Some("alice"));
        assert_eq!(decoded.password.as_deref(), Some("s3cr3t"));
        assert_eq!(decoded.client_random_prefix.as_deref(), Some("aabb"));
        assert_eq!(decoded.client_random_auth_key.as_deref(), Some("aabbccdd"));
        assert_eq!(decoded.custom_sni.as_deref(), Some("sni.example.com"));
        assert!(!decoded.has_ipv6);
        assert!(decoded.skip_verification);
        assert!(decoded.anti_dpi);
        assert_eq!(decoded.upstream_protocol, Protocol::Http3);
        assert_eq!(decoded.name.as_deref(), Some("Example VPN"));
        assert_eq!(
            decoded.dns_upstreams,
            vec!["tls://dns.adguard-dns.com".to_string()]
        );
        assert!(decoded.certificate.is_none());
    }

    #[test]
    fn test_ffi_encode_null_input() {
        let mut error: *mut DeepLinkError = std::ptr::null_mut();
        let ptr = encode(std::ptr::null(), &mut error);
        assert!(ptr.is_null(), "Should return NULL for null input");
        assert!(!error.is_null(), "Should set error for null input");
        error_free(error);
    }

    #[test]
    fn test_ffi_encode_invalid_input() {
        let input = CString::new("not a valid toml").unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();
        let ptr = encode(input.as_ptr(), &mut error);
        assert!(ptr.is_null(), "Should return NULL for invalid input");
        assert!(!error.is_null(), "Should set error for invalid input");
        error_free(error);
    }

    #[test]
    fn test_ffi_encode_subscription_only_endpoint() {
        // A subscription URL makes the static parameters an optional fallback.
        let endpoint_toml = "\
[endpoint]\n\
\n\
[endpoint.subscription]\n\
url = \"https://u:p@vpn.example.com/subscription\"\n";
        let input = CString::new(endpoint_toml).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();

        let uri_ptr = encode(input.as_ptr(), &mut error);
        assert!(
            !uri_ptr.is_null(),
            "A subscription-only endpoint must encode"
        );
        assert!(error.is_null(), "No error should be set on success");

        let uri = unsafe { CStr::from_ptr(uri_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        string_free(uri_ptr);
        let decoded = trusttunnel_deeplink::decode(&uri).unwrap();
        assert_eq!(
            decoded.subscription_url.as_deref(),
            Some("https://u:p@vpn.example.com/subscription")
        );
        assert!(decoded.hostname.unwrap_or_default().is_empty());
    }

    #[test]
    fn test_ffi_encode_requires_a_complete_endpoint_without_a_subscription() {
        // Without a subscription URL the static parameters are all required.
        let endpoint_toml = "\
[endpoint]\n\
hostname = \"vpn.example.com\"\n\
addresses = [\"1.2.3.4:443\"]\n\
username = \"alice\"\n";
        let input = CString::new(endpoint_toml).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();

        let ptr = encode(input.as_ptr(), &mut error);
        assert!(
            ptr.is_null(),
            "An endpoint without a subscription must be complete"
        );
        assert!(
            !error.is_null(),
            "Should set error for an incomplete endpoint"
        );
        let message = unsafe { CStr::from_ptr(trusttunnel_deeplink_error_message(&*error)) }
            .to_str()
            .unwrap()
            .to_string();
        error_free(error);
        assert!(
            message.contains("password"),
            "Error must name the missing field, got: {message}"
        );
    }

    #[test]
    fn test_ffi_encode_roundtrip() {
        let endpoint_toml = "\
[endpoint]\n\
hostname = \"vpn.example.com\"\n\
addresses = [\"1.2.3.4:443\"]\n\
username = \"alice\"\n\
password = \"s3cr3t\"\n\
name = \"Example VPN\"\n\
dns_upstreams = [\"tls://dns.adguard-dns.com\"]\n\
\n\
[endpoint.subscription]\n\
url = \"https://u:p@vpn.example.com/subscription\"\n";
        let input = CString::new(endpoint_toml).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();

        let uri_ptr = encode(input.as_ptr(), &mut error);
        assert!(!uri_ptr.is_null(), "Encode should succeed");
        assert!(error.is_null(), "No error should be set on success");

        let uri = unsafe { CStr::from_ptr(uri_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        string_free(uri_ptr);

        assert!(uri.starts_with("tt://?"), "URI must use the tt:// scheme");
        let decoded = trusttunnel_deeplink::decode(&uri).unwrap();
        assert_eq!(decoded.hostname.as_deref(), Some("vpn.example.com"));
        assert_eq!(decoded.name.as_deref(), Some("Example VPN"));
        assert_eq!(
            decoded.dns_upstreams,
            vec!["tls://dns.adguard-dns.com".to_string()]
        );
        assert_eq!(
            decoded.subscription_url.as_deref(),
            Some("https://u:p@vpn.example.com/subscription")
        );
    }

    #[test]
    fn test_ffi_export_import_roundtrip() {
        let endpoint = Endpoint {
            hostname: "vpn.example.com".to_string(),
            addresses: vec!["1.2.3.4:443".to_string(), "[2001:db8::1]:8443".to_string()],
            has_ipv6: false,
            username: "alice".to_string(),
            password: "s3cr3t".to_string(),
            client_random: "aabbccdd".to_string(),
            client_random_auth_key: "aabbccdd".to_string(),
            skip_verification: true,
            certificate: None,
            upstream_protocol: "http3".to_string(),
            tls_profile: "safari".to_string(),
            anti_dpi: true,
            custom_sni: "sni.example.com".to_string(),
            dns_upstreams: vec![
                "tls://dns.adguard-dns.com".to_string(),
                "8.8.8.8:53".to_string(),
            ],
            name: Some("Example VPN".to_string()),
            // The deep-link carries only the subscription URL; the last-fetch
            // time is local state, so it must stay absent for a full round-trip.
            subscription: Some(trusttunnel_settings::EndpointSubscription {
                url: "https://u:p@vpn.example.com/subscription".to_string(),
                last_fetched_at: None,
            }),
        };
        let mut endpoint_toml = toml::to_string(&EndpointWrapper { endpoint }).unwrap();
        let original: EndpointWrapper = toml::from_str(&endpoint_toml).unwrap();

        // Export the endpoint TOML as a deep-link.
        let input = CString::new(endpoint_toml.as_str()).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();
        let uri_ptr = encode(input.as_ptr(), &mut error);
        assert!(!uri_ptr.is_null(), "Encode should succeed");
        assert!(error.is_null(), "No error should be set on success");
        let uri = unsafe { CStr::from_ptr(uri_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        string_free(uri_ptr);

        // Reset all settings before importing.
        endpoint_toml.clear();
        assert!(endpoint_toml.is_empty(), "endpoint TOML must be reset");

        // Import the deep-link back into the endpoint TOML.
        let input = CString::new(uri).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();
        let restored_ptr = decode(input.as_ptr(), &mut error);
        assert!(!restored_ptr.is_null(), "Decode should succeed");
        assert!(error.is_null(), "No error should be set on success");
        let restored_toml = unsafe { CStr::from_ptr(restored_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        string_free(restored_ptr);

        let restored: EndpointWrapper = toml::from_str(&restored_toml).unwrap();
        assert!(
            restored.endpoint == original.endpoint,
            "endpoint restored from a deep-link must match the original"
        );
    }

    #[test]
    fn test_ffi_decode_rejects_unknown_tls_profile() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let config = DeepLinkConfig::builder()
            .hostname("vpn.example.com".to_string())
            .addresses(vec!["1.2.3.4:443".to_string()])
            .username("alice".to_string())
            .password("s3cr3t".to_string())
            .build()
            .unwrap();
        let mut payload = trusttunnel_deeplink::encode::encode_tlv_payload(&config).unwrap();
        payload.extend_from_slice(&[0x10, 0x01, 0x07]);
        let uri = CString::new(format!("tt://?{}", URL_SAFE_NO_PAD.encode(payload))).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();

        let ptr = decode(uri.as_ptr(), &mut error);

        assert!(ptr.is_null(), "Decode must fail for an unknown tls_profile");
        assert!(!error.is_null(), "Decode must set an error");
        let message = unsafe { CStr::from_ptr(trusttunnel_deeplink_error_message(&*error)) };
        assert!(
            message.to_str().unwrap().contains("0x07"),
            "Error must name the unknown profile byte"
        );
        error_free(error);
    }

    #[test]
    fn test_ffi_encode_rejects_unknown_tls_profile() {
        let endpoint_toml = "\
[endpoint]\n\
hostname = \"vpn.example.com\"\n\
addresses = [\"1.2.3.4:443\"]\n\
username = \"alice\"\n\
password = \"s3cr3t\"\n\
tls_profile = \"netscape\"\n";
        let input = CString::new(endpoint_toml).unwrap();
        let mut error: *mut DeepLinkError = std::ptr::null_mut();

        let ptr = encode(input.as_ptr(), &mut error);

        assert!(ptr.is_null(), "Encode must fail for an unknown tls_profile");
        assert!(!error.is_null(), "Encode must set an error");
        let message = unsafe { CStr::from_ptr(trusttunnel_deeplink_error_message(&*error)) };
        assert_eq!(
            message.to_str().unwrap(),
            "unsupported tls_profile: netscape"
        );
        error_free(error);
    }
}
