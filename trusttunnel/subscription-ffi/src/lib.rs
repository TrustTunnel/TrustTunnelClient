//! C ABI for the subscription primitives, consumed by `trusttunnel_client`
//! and callable from platform adapters. `panic = "abort"` makes any panic
//! fatal to the host process, so nothing here may panic: all inputs are
//! validated and all errors are returned.

use std::ffi::{c_char, CStr, CString};

/// Heap-allocated error handed to the caller; free with
/// [`trusttunnel_subscription_error_free`].
pub struct SubscriptionFfiError {
    code: CString,
    message: CString,
}

/// An error on its way to the C boundary: the stable code and the diagnostic.
struct FfiError {
    code: &'static str,
    message: String,
}

impl FfiError {
    /// An unexpected internal error rather than a defined subscription failure.
    fn internal(message: impl Into<String>) -> Self {
        FfiError {
            code: "internal_error",
            message: message.into(),
        }
    }
}

impl From<trusttunnel_subscription::SubscriptionError> for FfiError {
    fn from(error: trusttunnel_subscription::SubscriptionError) -> Self {
        FfiError {
            code: error.code(),
            message: error.to_string(),
        }
    }
}

fn make_error(code: &str, message: String) -> *mut SubscriptionFfiError {
    // A message with interior NULs cannot round-trip through CString; fall
    // back to a fixed string rather than panicking. Codes are `'static`
    // ASCII literals, so they always convert.
    let code = CString::new(code).unwrap_or_else(|_| CString::new("internal_error").unwrap());
    let message =
        CString::new(message).unwrap_or_else(|_| CString::new("subscription failure").unwrap());
    Box::into_raw(Box::new(SubscriptionFfiError { code, message }))
}

fn fail(error: *mut *mut SubscriptionFfiError, error_value: FfiError) {
    if !error.is_null() {
        unsafe { *error = make_error(error_value.code, error_value.message) };
    }
}

/// Reset the error out-parameter so that it is null unless the call fails.
fn reset_error(error: *mut *mut SubscriptionFfiError) {
    if !error.is_null() {
        unsafe { *error = std::ptr::null_mut() };
    }
}

/// Copy a borrowed C string into an owned `String`. Owning the value ties its
/// lifetime to the returned handle instead of letting the caller pick one for
/// a raw pointer; the copy is negligible next to the work these calls do.
fn cstr_arg(ptr: *const c_char, name: &str) -> Result<String, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::internal(format!("{name} is null")));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| FfiError::internal(format!("{name} is not valid UTF-8")))
}

/// Hand `result` to the caller: the string on success, or null with `*error`
/// set on failure.
fn outcome_string(
    result: Result<String, FfiError>,
    error: *mut *mut SubscriptionFfiError,
) -> *mut c_char {
    let result = result.and_then(|string| {
        CString::new(string).map_err(|_| FfiError::internal("result contains an interior NUL byte"))
    });
    match result {
        Ok(string) => string.into_raw(),
        Err(error_value) => {
            fail(error, error_value);
            std::ptr::null_mut()
        }
    }
}

/// Hand `result` to the caller: true on success, or false with `*error` set
/// on failure.
fn outcome_unit(result: Result<(), FfiError>, error: *mut *mut SubscriptionFfiError) -> bool {
    match result {
        Ok(()) => true,
        Err(error_value) => {
            fail(error, error_value);
            false
        }
    }
}

/// Fetch the subscription document for the endpoint described by the
/// endpoint TOML fragment (a document with an `[endpoint]` table) and return
/// the raw validated JSON body (free with
/// [`trusttunnel_subscription_string_free`]), or null on failure. The
/// subscription URL, the certificate pin (gated by the endpoint hostname)
/// and the verification policy are read from the endpoint. Blocks for the
/// duration of the request. The error message never contains the URL or
/// credentials.
///
/// # Safety
/// `endpoint_toml` must be null or a valid NUL-terminated C string; `error`
/// must be null or point to writable memory for one pointer.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_fetch_for_endpoint(
    endpoint_toml: *const c_char,
    error: *mut *mut SubscriptionFfiError,
) -> *mut c_char {
    reset_error(error);
    let result = (|| -> Result<String, FfiError> {
        let endpoint_toml = cstr_arg(endpoint_toml, "endpoint toml")?;
        trusttunnel_subscription::fetch_for_endpoint(
            &endpoint_toml,
            &trusttunnel_subscription::UreqTransport,
        )
        .map_err(FfiError::from)
    })();
    outcome_string(result, error)
}

/// Merge the subscription document (as returned by
/// [`trusttunnel_subscription_fetch_for_endpoint`]) into the endpoint TOML
/// fragment and return the updated fragment (free with
/// [`trusttunnel_subscription_string_free`]), or null on failure.
/// Everything the model does not represent — comments, key order, unknown
/// keys — is preserved.
///
/// # Safety
/// `endpoint_toml` and `subscription_json` must be null or valid
/// NUL-terminated C strings; `error` must be null or point to writable
/// memory for one pointer.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_apply_endpoint(
    endpoint_toml: *const c_char,
    subscription_json: *const c_char,
    error: *mut *mut SubscriptionFfiError,
) -> *mut c_char {
    reset_error(error);
    let result = (|| -> Result<String, FfiError> {
        let endpoint_toml = cstr_arg(endpoint_toml, "endpoint toml")?;
        let subscription_json = cstr_arg(subscription_json, "subscription json")?;
        trusttunnel_subscription::apply_endpoint(&endpoint_toml, &subscription_json)
            .map_err(FfiError::from)
    })();
    outcome_string(result, error)
}

/// Extract the `[endpoint]` subtree of the config text as a standalone TOML
/// document and return it (free with [`trusttunnel_subscription_string_free`]),
/// or null on failure. The subtree keeps its comments and unknown keys.
///
/// # Safety
/// `config_text` must be null or a valid NUL-terminated C string; `error`
/// must be null or point to writable memory for one pointer.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_extract_endpoint(
    config_text: *const c_char,
    error: *mut *mut SubscriptionFfiError,
) -> *mut c_char {
    reset_error(error);
    let result = (|| -> Result<String, FfiError> {
        let config_text = cstr_arg(config_text, "config text")?;
        trusttunnel_subscription::extract_endpoint(&config_text).map_err(FfiError::from)
    })();
    outcome_string(result, error)
}

/// Replace the config's `[endpoint]` subtree with the one from the endpoint
/// fragment and return the updated config (free with
/// [`trusttunnel_subscription_string_free`]), or null on failure. Everything
/// else in the config — comments, key order, unknown keys — is preserved.
///
/// # Safety
/// `config_text` and `endpoint_toml` must be null or valid NUL-terminated C
/// strings; `error` must be null or point to writable memory for one
/// pointer.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_replace_endpoint(
    config_text: *const c_char,
    endpoint_toml: *const c_char,
    error: *mut *mut SubscriptionFfiError,
) -> *mut c_char {
    reset_error(error);
    let result = (|| -> Result<String, FfiError> {
        let config_text = cstr_arg(config_text, "config text")?;
        let endpoint_toml = cstr_arg(endpoint_toml, "endpoint toml")?;
        trusttunnel_subscription::replace_endpoint(&config_text, &endpoint_toml)
            .map_err(FfiError::from)
    })();
    outcome_string(result, error)
}

/// Replace the file at `path` with `content` atomically, preserving the
/// original permission mode. The file must already exist — it is never
/// created. Return true on success, or false on failure.
///
/// # Safety
/// `path` and `content` must be null or valid NUL-terminated C strings;
/// `error` must be null or point to writable memory for one pointer.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_replace_file_atomic(
    path: *const c_char,
    content: *const c_char,
    error: *mut *mut SubscriptionFfiError,
) -> bool {
    reset_error(error);
    let result = (|| -> Result<(), FfiError> {
        let path = cstr_arg(path, "path")?;
        let content = cstr_arg(content, "content")?;
        trusttunnel_subscription::replace_file_atomic(&path, &content)
            .map_err(|e| FfiError::internal(e.to_string()))
    })();
    outcome_unit(result, error)
}

/// Free a string returned by a function in this library. Safe to call with
/// null.
///
/// # Safety
/// `string` must be null or a pointer previously returned by a function in
/// this library, passed at most once.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_string_free(string: *mut c_char) {
    if !string.is_null() {
        drop(unsafe { CString::from_raw(string) });
    }
}

/// Borrow the stable machine-readable code of an error object. The pointer
/// stays valid until [`trusttunnel_subscription_error_free`].
///
/// The set is a closed contract consumed by the platform adapters:
/// `no_subscription`, `invalid_url`, `invalid_credentials`,
/// `subscription_disabled`, `server_error`, `network_error`,
/// `invalid_document`, `unsupported_version`, `invalid_config`, and
/// `internal_error`.
///
/// # Safety
/// `error` must be a pointer previously returned in the error out-parameter
/// of a function in this library.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_error_code(
    error: *const SubscriptionFfiError,
) -> *const c_char {
    if error.is_null() {
        return c"internal_error".as_ptr();
    }
    unsafe { (*error).code.as_ptr() }
}

/// Borrow the diagnostic of an error object. The pointer stays valid until
/// [`trusttunnel_subscription_error_free`].
///
/// # Safety
/// `error` must be a pointer previously returned in the error out-parameter
/// of a function in this library.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_error_message(
    error: *const SubscriptionFfiError,
) -> *const c_char {
    if error.is_null() {
        return c"unknown error".as_ptr();
    }
    unsafe { (*error).message.as_ptr() }
}

/// Free an error object. Safe to call with null.
///
/// # Safety
/// `error` must be null or a pointer previously returned in the error
/// out-parameter of a function in this library, passed at most once.
#[no_mangle]
pub unsafe extern "C" fn trusttunnel_subscription_error_free(error: *mut SubscriptionFfiError) {
    if !error.is_null() {
        drop(unsafe { Box::from_raw(error) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "# keep me\n[endpoint]\nhostname = \"old.example.com\"\naddresses = [\"1.1.1.1:443\"]\nusername = \"alice\"\npassword = \"old\"\n[endpoint.subscription]\nurl = \"https://old.example.com/subscription\"\n[listener.socks]\naddress = \"127.0.0.1:1080\"\n";
    const ENDPOINT: &str = "# keep me\n[endpoint]\nhostname = \"old.example.com\"\naddresses = [\"1.1.1.1:443\"]\nusername = \"alice\"\npassword = \"old\"\n[endpoint.subscription]\nurl = \"https://old.example.com/subscription\"\n";
    const BODY: &str = r#"{"version":1,"hostname":"new.example.com","address":"5.6.7.8:443","username":"bob","password":"hunter2","has_ipv6":true,"upstream_protocol":"http3","anti_dpi":false,"skip_verification":false}"#;

    fn take_string(ptr: *mut c_char) -> String {
        let value = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { trusttunnel_subscription_string_free(ptr) };
        value
    }

    fn error_code(error: *mut SubscriptionFfiError) -> String {
        unsafe { CStr::from_ptr(trusttunnel_subscription_error_code(error)) }
            .to_str()
            .unwrap()
            .to_string()
    }

    fn error_message(error: *mut SubscriptionFfiError) -> String {
        let message = unsafe { CStr::from_ptr(trusttunnel_subscription_error_message(error)) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { trusttunnel_subscription_error_free(error) };
        message
    }

    #[test]
    fn endpoint_fetch_null_endpoint_is_an_error_not_a_crash() {
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out =
            unsafe { trusttunnel_subscription_fetch_for_endpoint(std::ptr::null(), &mut error) };
        assert!(out.is_null());
        assert_eq!(error_code(error), "internal_error");
        assert!(error_message(error).contains("null"));
    }

    #[test]
    fn endpoint_fetch_without_subscription_is_a_distinct_error() {
        let endpoint = CString::new(
            "[endpoint]\nhostname = \"h\"\naddresses = [\"1.1.1.1:443\"]\nusername = \"a\"\npassword = \"p\"\n",
        )
        .unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out =
            unsafe { trusttunnel_subscription_fetch_for_endpoint(endpoint.as_ptr(), &mut error) };
        assert!(out.is_null());
        assert_eq!(error_code(error), "no_subscription");
        assert_eq!(error_message(error), "No subscription URL configured.");
    }

    #[test]
    fn endpoint_fetch_with_invalid_endpoint_is_a_parse_error() {
        let endpoint = CString::new("not [valid toml").unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out =
            unsafe { trusttunnel_subscription_fetch_for_endpoint(endpoint.as_ptr(), &mut error) };
        assert!(out.is_null());
        assert_eq!(error_code(error), "invalid_config");
        assert!(error_message(error).contains("Failed to parse endpoint"));
    }

    #[test]
    fn apply_merges_and_returns_the_updated_endpoint() {
        let endpoint = CString::new(ENDPOINT).unwrap();
        let body = CString::new(BODY).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe {
            trusttunnel_subscription_apply_endpoint(endpoint.as_ptr(), body.as_ptr(), &mut error)
        };
        assert!(error.is_null());
        let updated = take_string(out);
        assert!(updated.contains("hostname = \"new.example.com\""));
        assert!(updated.contains("last_fetched_at"));
        assert!(updated.contains("# keep me"));
        assert!(!updated.contains("[listener]"), "unexpected: {updated}");
    }

    #[test]
    fn apply_invalid_document_is_an_error() {
        let endpoint = CString::new(ENDPOINT).unwrap();
        let body = CString::new(BODY.replace("\"version\":1", "\"version\":2")).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe {
            trusttunnel_subscription_apply_endpoint(endpoint.as_ptr(), body.as_ptr(), &mut error)
        };
        assert!(out.is_null());
        assert_eq!(error_code(error), "unsupported_version");
        assert!(error_message(error).contains("upgrade"));
    }

    #[test]
    fn apply_null_endpoint_is_an_error() {
        let body = CString::new(BODY).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe {
            trusttunnel_subscription_apply_endpoint(std::ptr::null(), body.as_ptr(), &mut error)
        };
        assert!(out.is_null());
        assert!(error_message(error).contains("null"));
    }

    #[test]
    fn extract_returns_the_endpoint_subtree() {
        let config = CString::new(CONFIG).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe { trusttunnel_subscription_extract_endpoint(config.as_ptr(), &mut error) };
        assert!(error.is_null());
        let fragment = take_string(out);
        assert!(fragment.contains("hostname = \"old.example.com\""));
        assert!(fragment.contains("[endpoint.subscription]"));
        assert!(!fragment.contains("[listener]"), "unexpected: {fragment}");
    }

    #[test]
    fn extract_null_config_is_an_error() {
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out =
            unsafe { trusttunnel_subscription_extract_endpoint(std::ptr::null(), &mut error) };
        assert!(out.is_null());
        assert!(error_message(error).contains("null"));
    }

    #[test]
    fn replace_swaps_the_endpoint_and_preserves_the_config() {
        let config = CString::new(CONFIG).unwrap();
        let endpoint =
            CString::new(ENDPOINT.replace("old.example.com", "new.example.com")).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe {
            trusttunnel_subscription_replace_endpoint(
                config.as_ptr(),
                endpoint.as_ptr(),
                &mut error,
            )
        };
        assert!(error.is_null());
        let updated = take_string(out);
        assert!(updated.contains("hostname = \"new.example.com\""));
        assert!(updated.contains("# keep me"));
        assert!(updated.contains("[listener.socks]"));
    }

    #[test]
    fn replace_null_endpoint_is_an_error() {
        let config = CString::new(CONFIG).unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let out = unsafe {
            trusttunnel_subscription_replace_endpoint(config.as_ptr(), std::ptr::null(), &mut error)
        };
        assert!(out.is_null());
        assert!(error_message(error).contains("null"));
    }

    #[test]
    fn replace_missing_file_is_an_error_not_a_creation() {
        let dir = std::env::temp_dir().join(format!("ffi-write-missing-{}", std::process::id()));
        let path_buf = dir.join("nope.toml");
        let path = CString::new(path_buf.to_str().unwrap()).unwrap();
        let content = CString::new("x").unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let replaced = unsafe {
            trusttunnel_subscription_replace_file_atomic(
                path.as_ptr(),
                content.as_ptr(),
                &mut error,
            )
        };
        assert!(!replaced);
        assert!(!path_buf.exists());
        assert_eq!(error_code(error), "internal_error");
        unsafe { trusttunnel_subscription_error_free(error) };
    }

    #[test]
    fn replace_writes_content_and_preserves_mode() {
        let dir = std::env::temp_dir().join(format!("ffi-write-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path_buf = dir.join("config.toml");
        std::fs::write(&path_buf, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path_buf, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let path = CString::new(path_buf.to_str().unwrap()).unwrap();
        let content = CString::new("new").unwrap();
        let mut error: *mut SubscriptionFfiError = std::ptr::null_mut();
        let replaced = unsafe {
            trusttunnel_subscription_replace_file_atomic(
                path.as_ptr(),
                content.as_ptr(),
                &mut error,
            )
        };
        assert!(replaced);
        assert!(error.is_null());
        assert_eq!(std::fs::read_to_string(&path_buf).unwrap(), "new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path_buf).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn string_free_accepts_null() {
        unsafe { trusttunnel_subscription_string_free(std::ptr::null_mut()) };
    }
}
